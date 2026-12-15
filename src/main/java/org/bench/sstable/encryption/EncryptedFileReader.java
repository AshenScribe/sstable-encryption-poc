package org.bench.sstable.encryption;

import javax.crypto.SecretKey;
import java.io.EOFException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.Provider;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Thread-safe, FileChannel-based reader for encrypted fixed-slot files.
 */
public final class EncryptedFileReader implements AutoCloseable {

    public enum IoMode {
        BUFFERED,
        DIRECT
    }

    public enum CryptoMode {
        DIRECT_BUFFER,
        HEAP_STAGED
    }

    private static final AtomicLong NEXT_CACHE_FILE_ID = new AtomicLong(1L);

    public static final class ReadStats {
        public long logicalBytesRead;
        public long bytesDecrypted;
        public long physicalBytesRead;
        public long cacheHits;
        public long cacheMisses;

        public double readAmplification() {
            return logicalBytesRead == 0 ? 0.0 : (double) bytesDecrypted / logicalBytesRead;
        }
    }

    private final long cacheFileId = NEXT_CACHE_FILE_ID.getAndIncrement();
    private final FileChannel channel;
    private final FileMetadata metadata;
    private final EncryptionFormat format;
    private final RecordCache cache;
    private final IoMode ioMode;
    private final CryptoMode cryptoMode;
    private final int ioAlignment;
    private final ThreadLocal<RecordCodec> threadCodec;
    private final ThreadLocal<ByteBuffer> threadSlotBuf;
    private final ThreadLocal<ByteBuffer> threadPlaintextBuf;

    public static EncryptedFileReader open(
            Path dataFile,
            byte[] dek,
            RecordCache cache,
            Provider provider) throws IOException {
        return open(dataFile, FileMetadata.defaultMetaPath(dataFile), dek, cache, provider);
    }

    public static EncryptedFileReader open(
            Path dataFile,
            Path metaFile,
            byte[] dek,
            RecordCache cache,
            Provider provider) throws IOException {
        return open(dataFile, metaFile, dek, cache, provider, IoMode.BUFFERED, CryptoMode.DIRECT_BUFFER);
    }

    public static EncryptedFileReader open(
            Path dataFile,
            Path metaFile,
            byte[] dek,
            RecordCache cache,
            Provider provider,
            IoMode ioMode,
            CryptoMode cryptoMode) throws IOException {
        Objects.requireNonNull(dataFile, "dataFile");
        Objects.requireNonNull(metaFile, "metaFile");
        Objects.requireNonNull(dek, "dek");
        Objects.requireNonNull(ioMode, "ioMode");
        Objects.requireNonNull(cryptoMode, "cryptoMode");

        FileMetadata metadata = FileMetadata.readAndVerify(metaFile, dek);
        EncryptionFormat format = metadata.format();
        if (cache != null && cache.format().plaintextRecordSize() != format.plaintextRecordSize()) {
            throw new IllegalArgumentException(
                    "RecordCache format " + cache.format() + " does not match file format " + format);
        }

        boolean useDirectIo = (ioMode == IoMode.DIRECT);
        FileChannel ch = DirectIoSupport.openReadChannel(dataFile, useDirectIo, format);
        try {
            long actualSize = ch.size();
            if (actualSize != metadata.physicalLength()) {
                throw new IOException(
                        "Physical file size mismatch: expected " + metadata.physicalLength() + ", actual " + actualSize);
            }
        } catch (IOException | RuntimeException e) {
            ch.close();
            throw e;
        }

        int blockSize = useDirectIo ? DirectIoSupport.blockSizeFor(dataFile) : 1;
        SecretKey kComp = HkdfSha256.deriveComponentKey(
                dek,
                metadata.componentSalt(),
                metadata.sstableId(),
                metadata.componentId(),
                metadata.cipherSuiteId());

        return new EncryptedFileReader(ch, metadata, kComp, cache, provider, ioMode, cryptoMode, blockSize);
    }

    private EncryptedFileReader(
            FileChannel channel,
            FileMetadata metadata,
            SecretKey kComp,
            RecordCache cache,
            Provider provider,
            IoMode ioMode,
            CryptoMode cryptoMode,
            int ioAlignment) {
        this.channel = channel;
        this.metadata = metadata;
        this.format = metadata.format();
        this.cache = cache;
        this.ioMode = ioMode;
        this.cryptoMode = cryptoMode;
        this.ioAlignment = ioAlignment;
        this.threadCodec = ThreadLocal.withInitial(() -> new RecordCodec(
                format,
                kComp,
                metadata.sstableId(),
                metadata.componentId(),
                metadata.componentSalt(),
                metadata.cipherSuiteId(),
                provider));
        this.threadSlotBuf = ThreadLocal.withInitial(() -> ioMode == IoMode.DIRECT
                ? DirectIoSupport.allocateAlignedDirect(format.physicalSlotSize(), ioAlignment)
                : ByteBuffer.allocateDirect(format.physicalSlotSize()));
        this.threadPlaintextBuf = ThreadLocal.withInitial(() -> ByteBuffer.allocateDirect(format.plaintextRecordSize()));
    }

    public FileMetadata metadata() {
        return metadata;
    }

    public EncryptionFormat format() {
        return format;
    }

    public IoMode ioMode() {
        return ioMode;
    }

    public CryptoMode cryptoMode() {
        return cryptoMode;
    }

    public int ioAlignment() {
        return ioAlignment;
    }

    public long logicalLength() {
        return metadata.logicalLength();
    }

    public int read(long logicalOffset, byte[] dst, int off, int len) throws IOException {
        return read(logicalOffset, ByteBuffer.wrap(dst, off, len), null);
    }

    public int read(long logicalOffset, ByteBuffer dst) throws IOException {
        return read(logicalOffset, dst, null);
    }

    public int read(long logicalOffset, ByteBuffer dst, ReadStats stats) throws IOException {
        if (logicalOffset < 0) {
            throw new IllegalArgumentException("logicalOffset must be >= 0: " + logicalOffset);
        }
        if (!dst.hasRemaining()) {
            return 0;
        }
        long totalLogical = metadata.logicalLength();
        if (logicalOffset >= totalLogical) {
            return -1;
        }

        int toRead = (int) Math.min(dst.remaining(), totalLogical - logicalOffset);
        int remaining = toRead;
        long cursor = logicalOffset;

        while (remaining > 0) {
            long recordIndex = format.recordIndex(cursor);
            int intraRecord = format.intraRecordOffset(cursor);
            int validLen = format.validPlaintextLengthForRecord(recordIndex, totalLogical);
            int chunkLen = Math.min(remaining, validLen - intraRecord);

            if (cache != null) {
                int copied = cache.get(cacheFileId, recordIndex, intraRecord, chunkLen, dst);
                if (copied >= 0) {
                    if (stats != null) {
                        stats.cacheHits++;
                        stats.logicalBytesRead += copied;
                    }
                    cursor += copied;
                    remaining -= copied;
                    continue;
                }
                if (stats != null) {
                    stats.cacheMisses++;
                }
            }

            ByteBuffer plainBuf = loadAndVerifyRecord(recordIndex, validLen, stats);
            if (cache != null) {
                plainBuf.position(0).limit(validLen);
                cache.putAuthenticated(cacheFileId, recordIndex, plainBuf, validLen);
            }

            plainBuf.position(intraRecord).limit(intraRecord + chunkLen);
            dst.put(plainBuf);
            if (stats != null) {
                stats.logicalBytesRead += chunkLen;
            }
            cursor += chunkLen;
            remaining -= chunkLen;
        }
        return toRead;
    }

    private ByteBuffer loadAndVerifyRecord(long recordIndex, int validLen, ReadStats stats) throws IOException {
        ByteBuffer slotBuf = threadSlotBuf.get();
        ByteBuffer plainBuf = threadPlaintextBuf.get();
        slotBuf.clear();
        long physOffset = format.physicalOffset(recordIndex);

        int totalRead = 0;
        while (slotBuf.hasRemaining()) {
            int n = channel.read(slotBuf, physOffset + totalRead);
            if (n < 0) {
                throw new EOFException("Unexpected EOF while reading record " + recordIndex);
            }
            totalRead += n;
        }
        if (stats != null) {
            stats.physicalBytesRead += totalRead;
        }

        slotBuf.flip();
        plainBuf.clear();
        try {
            RecordCodec codec = threadCodec.get();
            if (cryptoMode == CryptoMode.HEAP_STAGED) {
                codec.decryptDirectStaged(slotBuf, recordIndex, validLen, plainBuf);
            } else {
                codec.decryptDirect(slotBuf, recordIndex, validLen, plainBuf);
            }
        } catch (GeneralSecurityException e) {
            throw new IOException("Authentication/decryption failed at record " + recordIndex, e);
        }
        if (stats != null) {
            stats.bytesDecrypted += validLen;
        }
        plainBuf.flip();
        return plainBuf;
    }

    @Override
    public void close() throws IOException {
        channel.close();
    }
}