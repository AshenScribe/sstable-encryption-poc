package org.bench.sstable.encryption;

import javax.crypto.Mac;
import javax.crypto.SecretKey;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Objects;

/**
 * Authenticated side-metadata for a single encrypted component file.
 */
public final class FileMetadata {

    public static final byte[] MAGIC = "CSSE".getBytes(StandardCharsets.US_ASCII);
    public static final int FORMAT_VERSION = 1;
    private static final int HMAC_BYTES = 32;

    private final byte[] sstableId;
    private final String componentId;
    private final byte[] componentSalt;
    private final byte cipherSuiteId;
    private final EncryptionFormat format;
    private final long logicalLength;
    private final long physicalLength;

    public FileMetadata(
            byte[] sstableId,
            String componentId,
            byte[] componentSalt,
            byte cipherSuiteId,
            EncryptionFormat format,
            long logicalLength,
            long physicalLength) {
        if (sstableId == null || sstableId.length != EncryptionFormat.SSTABLE_ID_BYTES) {
            throw new IllegalArgumentException("sstableId must be 16 bytes");
        }
        if (componentSalt == null || componentSalt.length != EncryptionFormat.SALT_BYTES) {
            throw new IllegalArgumentException("componentSalt must be 16 bytes");
        }
        this.sstableId = sstableId.clone();
        this.componentId = Objects.requireNonNull(componentId, "componentId");
        this.componentSalt = componentSalt.clone();
        this.cipherSuiteId = cipherSuiteId;
        this.format = Objects.requireNonNull(format, "format");
        if (logicalLength < 0 || physicalLength != format.physicalLengthForLogical(logicalLength)) {
            throw new IllegalArgumentException("Invalid logical/physical lengths");
        }
        this.logicalLength = logicalLength;
        this.physicalLength = physicalLength;
    }

    public static Path defaultMetaPath(Path dataFile) {
        return dataFile.resolveSibling(dataFile.getFileName().toString() + ".meta");
    }

    public byte[] sstableId() {
        return sstableId.clone();
    }

    public String componentId() {
        return componentId;
    }

    public byte[] componentSalt() {
        return componentSalt.clone();
    }

    public byte cipherSuiteId() {
        return cipherSuiteId;
    }

    public EncryptionFormat format() {
        return format;
    }

    public long logicalLength() {
        return logicalLength;
    }

    public long physicalLength() {
        return physicalLength;
    }

    public long recordCount() {
        if (logicalLength == 0) {
            return 0;
        }
        return (logicalLength + format.plaintextRecordSize() - 1L) / format.plaintextRecordSize();
    }

    public byte[] serialize(byte[] dek) {
        byte[] compIdBytes = componentId.getBytes(StandardCharsets.UTF_8);
        if (compIdBytes.length > 65535) {
            throw new IllegalArgumentException("componentId too long");
        }
        int bodyLen = 4
                + 4
                + EncryptionFormat.SSTABLE_ID_BYTES
                + 2 + compIdBytes.length
                + EncryptionFormat.SALT_BYTES
                + 1
                + 4
                + 4
                + 8
                + 8;

        ByteBuffer buf = ByteBuffer.allocate(bodyLen + HMAC_BYTES).order(ByteOrder.BIG_ENDIAN);
        buf.put(MAGIC);
        buf.putInt(FORMAT_VERSION);
        buf.put(sstableId);
        buf.putShort((short) compIdBytes.length);
        buf.put(compIdBytes);
        buf.put(componentSalt);
        buf.put(cipherSuiteId);
        buf.putInt(format.plaintextRecordSize());
        buf.putInt(format.physicalSlotSize());
        buf.putLong(logicalLength);
        buf.putLong(physicalLength);

        byte[] hmac = computeHmac(dek, sstableId, buf.array(), bodyLen);
        buf.put(hmac);
        return buf.array();
    }

    public void writeTo(Path metaFile, byte[] dek) throws IOException {
        Files.write(metaFile, serialize(dek));
    }

    public static FileMetadata readAndVerify(Path metaFile, byte[] dek) throws IOException {
        byte[] bytes = Files.readAllBytes(metaFile);
        return parseAndVerify(bytes, dek);
    }

    public static FileMetadata parseAndVerify(byte[] bytes, byte[] dek) throws IOException {
        int minSize = 4 + 4 + 16 + 2 + 16 + 1 + 4 + 4 + 8 + 8 + HMAC_BYTES;
        if (bytes.length < minSize) {
            throw new IOException("Metadata file truncated: " + bytes.length + " bytes");
        }
        ByteBuffer buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN);
        byte[] magic = new byte[4];
        buf.get(magic);
        if (!Arrays.equals(magic, MAGIC)) {
            throw new IOException("Invalid metadata magic");
        }
        int version = buf.getInt();
        if (version != FORMAT_VERSION) {
            throw new IOException("Unsupported metadata version: " + version);
        }
        byte[] sstableId = new byte[EncryptionFormat.SSTABLE_ID_BYTES];
        buf.get(sstableId);

        int compIdLen = Short.toUnsignedInt(buf.getShort());
        if (buf.remaining() < compIdLen + 16 + 1 + 4 + 4 + 8 + 8 + HMAC_BYTES) {
            throw new IOException("Metadata length mismatch");
        }
        byte[] compIdBytes = new byte[compIdLen];
        buf.get(compIdBytes);
        String componentId = new String(compIdBytes, StandardCharsets.UTF_8);

        byte[] componentSalt = new byte[EncryptionFormat.SALT_BYTES];
        buf.get(componentSalt);
        byte cipherSuiteId = buf.get();
        int plaintextRecordSize = buf.getInt();
        int physicalSlotSize = buf.getInt();
        long logicalLength = buf.getLong();
        long physicalLength = buf.getLong();

        int bodyLen = buf.position();
        if (buf.remaining() != HMAC_BYTES) {
            throw new IOException("Trailing bytes in metadata");
        }
        byte[] storedHmac = new byte[HMAC_BYTES];
        buf.get(storedHmac);

        byte[] expectedHmac = computeHmac(dek, sstableId, bytes, bodyLen);
        if (!MessageDigest.isEqual(expectedHmac, storedHmac)) {
            throw new SecurityException("Metadata HMAC verification failed");
        }

        EncryptionFormat fmt = new EncryptionFormat(plaintextRecordSize, physicalSlotSize);
        return new FileMetadata(
                sstableId, componentId, componentSalt, cipherSuiteId, fmt, logicalLength, physicalLength);
    }

    private static byte[] computeHmac(byte[] dek, byte[] sstableId, byte[] payload, int length) {
        SecretKey kMeta = HkdfSha256.deriveMetadataKey(dek, sstableId);
        try {
            Mac mac = Mac.getInstance(HkdfSha256.HMAC_ALGORITHM);
            mac.init(kMeta);
            mac.update(payload, 0, length);
            return mac.doFinal();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to compute metadata HMAC", e);
        }
    }
}