package org.bench.sstable.encryption;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.Provider;
import java.security.SecureRandom;
import java.util.Objects;

/**
 * Sequential FileChannel-based writer that encrypts logical byte streams into fixed physical slots
 * and writes authenticated side-metadata upon finish/close.
 */
public final class EncryptedFileWriter implements AutoCloseable {

    private static final SecureRandom RNG = new SecureRandom();

    private final Path dataFile;
    private final Path metaFile;
    private final FileChannel channel;
    private final byte[] dek;
    private final byte[] sstableId;
    private final String componentId;
    private final byte[] componentSalt;
    private final byte cipherSuiteId;
    private final EncryptionFormat format;
    private final RecordCodec codec;

    private final ByteBuffer plaintextBuf;
    private final ByteBuffer slotBuf;

    private long logicalLength = 0L;
    private long nextRecordIndex = 0L;
    private boolean finished = false;
    private boolean closed = false;

    public static EncryptedFileWriter create(
            Path dataFile,
            EncryptionFormat format,
            Provider provider) throws IOException {
        byte[] dek = new byte[EncryptionFormat.DEK_BYTES];
        byte[] sstableId = new byte[EncryptionFormat.SSTABLE_ID_BYTES];
        byte[] salt = new byte[EncryptionFormat.SALT_BYTES];
        RNG.nextBytes(dek);
        RNG.nextBytes(sstableId);
        RNG.nextBytes(salt);
        return new EncryptedFileWriter(
                dataFile,
                FileMetadata.defaultMetaPath(dataFile),
                dek,
                sstableId,
                "Data.db",
                salt,
                EncryptionFormat.DEFAULT_CIPHER_SUITE_ID,
                format,
                provider);
    }

    public EncryptedFileWriter(
            Path dataFile,
            Path metaFile,
            byte[] dek,
            byte[] sstableId,
            String componentId,
            byte[] componentSalt,
            byte cipherSuiteId,
            EncryptionFormat format,
            Provider provider) throws IOException {
        this.dataFile = Objects.requireNonNull(dataFile, "dataFile");
        this.metaFile = Objects.requireNonNull(metaFile, "metaFile");
        this.dek = Objects.requireNonNull(dek, "dek").clone();
        this.sstableId = Objects.requireNonNull(sstableId, "sstableId").clone();
        this.componentId = Objects.requireNonNull(componentId, "componentId");
        this.componentSalt = Objects.requireNonNull(componentSalt, "componentSalt").clone();
        this.cipherSuiteId = cipherSuiteId;
        this.format = Objects.requireNonNull(format, "format");

        SecretKey kComp = HkdfSha256.deriveComponentKey(
                this.dek, this.componentSalt, this.sstableId, this.componentId, this.cipherSuiteId);
        this.codec = new RecordCodec(
                format, kComp, this.sstableId, this.componentId, this.componentSalt, this.cipherSuiteId, provider);

        this.plaintextBuf = ByteBuffer.allocateDirect(format.plaintextRecordSize());
        this.slotBuf = ByteBuffer.allocateDirect(format.physicalSlotSize());
        this.channel = FileChannel.open(
                dataFile,
                StandardOpenOption.CREATE,
                StandardOpenOption.WRITE,
                StandardOpenOption.TRUNCATE_EXISTING);
    }

    public byte[] dek() {
        return dek.clone();
    }

    public Path dataFile() {
        return dataFile;
    }

    public Path metaFile() {
        return metaFile;
    }

    public long logicalLength() {
        return logicalLength;
    }

    public void write(byte[] src, int off, int len) throws IOException {
        write(ByteBuffer.wrap(src, off, len));
    }

    public void write(ByteBuffer src) throws IOException {
        if (finished || closed) {
            throw new IllegalStateException("Writer already finished/closed");
        }
        while (src.hasRemaining()) {
            int space = plaintextBuf.remaining();
            if (src.remaining() >= space) {
                int origLimit = src.limit();
                src.limit(src.position() + space);
                plaintextBuf.put(src);
                src.limit(origLimit);
                logicalLength += space;
                flushRecord(format.plaintextRecordSize());
            } else {
                int toCopy = src.remaining();
                plaintextBuf.put(src);
                logicalLength += toCopy;
            }
        }
    }

    public FileMetadata finish(boolean fsync) throws IOException {
        if (finished) {
            throw new IllegalStateException("Writer already finished");
        }
        if (plaintextBuf.position() > 0) {
            flushRecord(plaintextBuf.position());
        }
        if (fsync) {
            channel.force(true);
        }
        long physicalLength = nextRecordIndex * (long) format.physicalSlotSize();
        FileMetadata metadata = new FileMetadata(
                sstableId, componentId, componentSalt, cipherSuiteId, format, logicalLength, physicalLength);
        metadata.writeTo(metaFile, dek);
        finished = true;
        return metadata;
    }

    private void flushRecord(int validPlaintextLen) throws IOException {
        plaintextBuf.flip();
        slotBuf.clear();
        try {
            codec.encryptDirectStaged(plaintextBuf, validPlaintextLen, nextRecordIndex, slotBuf);
        } catch (GeneralSecurityException e) {
            throw new IOException("Encryption failure at record " + nextRecordIndex, e);
        }
        slotBuf.flip();
        while (slotBuf.hasRemaining()) {
            channel.write(slotBuf);
        }
        plaintextBuf.clear();
        nextRecordIndex++;
    }

    @Override
    public void close() throws IOException {
        if (closed) {
            return;
        }
        try {
            if (!finished) {
                finish(false);
            }
        } finally {
            closed = true;
            channel.close();
        }
    }
}