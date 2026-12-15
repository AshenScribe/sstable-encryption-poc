package org.bench.sstable.encryption;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * Fixed-slot AES-256-GCM record format parameters and big-endian AAD/nonce builders.
 */
public final class EncryptionFormat {

    public static final byte[] FORMAT_LABEL = "CSSE1".getBytes(StandardCharsets.US_ASCII);
    public static final int TAG_BYTES = 16;
    public static final int TAG_BITS = 128;
    public static final int NONCE_BYTES = 12;
    public static final int DEK_BYTES = 32;
    public static final int SSTABLE_ID_BYTES = 16;
    public static final int SALT_BYTES = 16;
    public static final byte DEFAULT_CIPHER_SUITE_ID = 1; // AES-256-GCM

    /** NIST SP 800-38D invocation limit per (key, salt) pair. */
    public static final long MAX_RECORDS_PER_KEY = 1L << 32;

    public static final EncryptionFormat SLOT_4K = new EncryptionFormat(4080, 4096);
    public static final EncryptionFormat SLOT_16K = new EncryptionFormat(16368, 16384);
    public static final EncryptionFormat SLOT_64K = new EncryptionFormat(65520, 65536);

    private final int plaintextRecordSize;
    private final int physicalSlotSize;

    public EncryptionFormat(int plaintextRecordSize, int physicalSlotSize) {
        if (plaintextRecordSize <= 0) {
            throw new IllegalArgumentException("plaintextRecordSize must be > 0");
        }
        if (physicalSlotSize != plaintextRecordSize + TAG_BYTES) {
            throw new IllegalArgumentException(
                    "physicalSlotSize (" + physicalSlotSize + ") must equal plaintextRecordSize + " + TAG_BYTES);
        }
        this.plaintextRecordSize = plaintextRecordSize;
        this.physicalSlotSize = physicalSlotSize;
    }

    public static EncryptionFormat forSlotSize(int slotSize) {
        return switch (slotSize) {
            case 4096 -> SLOT_4K;
            case 16384 -> SLOT_16K;
            case 65536 -> SLOT_64K;
            default -> new EncryptionFormat(slotSize - TAG_BYTES, slotSize);
        };
    }

    public int plaintextRecordSize() {
        return plaintextRecordSize;
    }

    public int physicalSlotSize() {
        return physicalSlotSize;
    }

    public long recordIndex(long logicalOffset) {
        if (logicalOffset < 0) {
            throw new IllegalArgumentException("logicalOffset must be >= 0: " + logicalOffset);
        }
        return logicalOffset / plaintextRecordSize;
    }

    public int intraRecordOffset(long logicalOffset) {
        if (logicalOffset < 0) {
            throw new IllegalArgumentException("logicalOffset must be >= 0: " + logicalOffset);
        }
        return (int) (logicalOffset % plaintextRecordSize);
    }

    public long physicalOffset(long recordIndex) {
        if (recordIndex < 0) {
            throw new IllegalArgumentException("recordIndex must be >= 0: " + recordIndex);
        }
        return recordIndex * (long) physicalSlotSize;
    }

    public long physicalLengthForLogical(long logicalLength) {
        if (logicalLength < 0) {
            throw new IllegalArgumentException("logicalLength must be >= 0: " + logicalLength);
        }
        if (logicalLength == 0) {
            return 0L;
        }
        long recordCount = (logicalLength + plaintextRecordSize - 1L) / plaintextRecordSize;
        return recordCount * (long) physicalSlotSize;
    }

    public int validPlaintextLengthForRecord(long recordIndex, long totalLogicalLength) {
        if (totalLogicalLength == 0) {
            return 0;
        }
        long start = recordIndex * (long) plaintextRecordSize;
        if (start >= totalLogicalLength) {
            throw new IllegalArgumentException("recordIndex out of bounds: " + recordIndex);
        }
        long remaining = totalLogicalLength - start;
        return (int) Math.min(plaintextRecordSize, remaining);
    }

    /**
     * Builds the 96-bit GCM nonce: 0x00000000 || uint64_be(record_index).
     */
    public static void writeNonce(long recordIndex, byte[] out12) {
        if (recordIndex < 0) {
            throw new IllegalArgumentException("recordIndex must be >= 0: " + recordIndex);
        }
        Objects.requireNonNull(out12, "out12");
        if (out12.length != NONCE_BYTES) {
            throw new IllegalArgumentException("Nonce buffer must be 12 bytes");
        }
        out12[0] = 0;
        out12[1] = 0;
        out12[2] = 0;
        out12[3] = 0;
        out12[4] = (byte) (recordIndex >>> 56);
        out12[5] = (byte) (recordIndex >>> 48);
        out12[6] = (byte) (recordIndex >>> 40);
        out12[7] = (byte) (recordIndex >>> 32);
        out12[8] = (byte) (recordIndex >>> 24);
        out12[9] = (byte) (recordIndex >>> 16);
        out12[10] = (byte) (recordIndex >>> 8);
        out12[11] = (byte) recordIndex;
    }

    public static int aadLength(byte[] componentIdUtf8) {
        return FORMAT_LABEL.length
                + SSTABLE_ID_BYTES
                + 2
                + componentIdUtf8.length
                + SALT_BYTES
                + Long.BYTES
                + Integer.BYTES
                + 1;
    }

    public static byte[] buildAad(
            byte[] sstableId,
            byte[] componentIdUtf8,
            byte[] componentSalt,
            long recordIndex,
            int validPlaintextLen,
            byte cipherSuiteId) {
        byte[] aad = new byte[aadLength(componentIdUtf8)];
        writeAad(aad, sstableId, componentIdUtf8, componentSalt, recordIndex, validPlaintextLen, cipherSuiteId);
        return aad;
    }

    public static void writeAad(
            byte[] dst,
            byte[] sstableId,
            byte[] componentIdUtf8,
            byte[] componentSalt,
            long recordIndex,
            int validPlaintextLen,
            byte cipherSuiteId) {
        validateHeaderInputs(sstableId, componentIdUtf8, componentSalt, recordIndex, validPlaintextLen);
        ByteBuffer buf = ByteBuffer.wrap(dst).order(ByteOrder.BIG_ENDIAN);
        buf.put(FORMAT_LABEL);
        buf.put(sstableId);
        buf.putShort((short) componentIdUtf8.length);
        buf.put(componentIdUtf8);
        buf.put(componentSalt);
        buf.putLong(recordIndex);
        buf.putInt(validPlaintextLen);
        buf.put(cipherSuiteId);
    }

    private static void validateHeaderInputs(
            byte[] sstableId,
            byte[] componentIdUtf8,
            byte[] componentSalt,
            long recordIndex,
            int validPlaintextLen) {
        if (sstableId == null || sstableId.length != SSTABLE_ID_BYTES) {
            throw new IllegalArgumentException("sstableId must be 16 bytes");
        }
        if (componentIdUtf8 == null || componentIdUtf8.length > 65535) {
            throw new IllegalArgumentException("componentIdUtf8 length out of uint16 range");
        }
        if (componentSalt == null || componentSalt.length != SALT_BYTES) {
            throw new IllegalArgumentException("componentSalt must be 16 bytes");
        }
        if (recordIndex < 0) {
            throw new IllegalArgumentException("recordIndex must be >= 0");
        }
        if (validPlaintextLen < 0) {
            throw new IllegalArgumentException("validPlaintextLen must be >= 0");
        }
    }

    @Override
    public String toString() {
        return "EncryptionFormat{plaintext=" + plaintextRecordSize + ", slot=" + physicalSlotSize + "}";
    }
}