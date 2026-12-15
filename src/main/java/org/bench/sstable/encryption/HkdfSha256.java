package org.bench.sstable.encryption;

import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Objects;

/**
 * RFC 5869 HKDF-SHA-256 implementation using {@link Mac}.
 */
public final class HkdfSha256 {

    public static final String HMAC_ALGORITHM = "HmacSHA256";
    public static final int HASH_LEN = 32;

    private static final byte[] COMP_INFO_PREFIX =
            "cassandra-sstable-comp-v1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] META_INFO_PREFIX =
            "cassandra-sstable-meta-hmac-v1".getBytes(StandardCharsets.US_ASCII);

    private HkdfSha256() {
    }

    public static byte[] extract(byte[] salt, byte[] ikm) {
        Objects.requireNonNull(ikm, "ikm");
        byte[] effectiveSalt = (salt == null || salt.length == 0) ? new byte[HASH_LEN] : salt;
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(effectiveSalt, HMAC_ALGORITHM));
            return mac.doFinal(ikm);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to run HKDF-Extract", e);
        }
    }

    public static byte[] expand(byte[] prk, byte[] info, int length) {
        Objects.requireNonNull(prk, "prk");
        if (prk.length < HASH_LEN) {
            throw new IllegalArgumentException("PRK must be at least " + HASH_LEN + " bytes");
        }
        if (length < 0 || length > 255 * HASH_LEN) {
            throw new IllegalArgumentException("length must be in [0, " + (255 * HASH_LEN) + "]: " + length);
        }
        if (length == 0) {
            return new byte[0];
        }
        byte[] effectiveInfo = (info == null) ? new byte[0] : info;
        byte[] okm = new byte[length];
        byte[] tPrev = new byte[0];
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(prk, HMAC_ALGORITHM));
            int blocks = (length + HASH_LEN - 1) / HASH_LEN;
            int offset = 0;
            for (int i = 1; i <= blocks; i++) {
                mac.reset();
                mac.update(tPrev);
                mac.update(effectiveInfo);
                mac.update((byte) i);
                byte[] tCurr = mac.doFinal();
                int toCopy = Math.min(HASH_LEN, length - offset);
                System.arraycopy(tCurr, 0, okm, offset, toCopy);
                offset += toCopy;
                tPrev = tCurr;
            }
            return okm;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to run HKDF-Expand", e);
        } finally {
            Arrays.fill(tPrev, (byte) 0);
        }
    }

    public static byte[] deriveKey(byte[] ikm, byte[] salt, byte[] info, int length) {
        byte[] prk = extract(salt, ikm);
        try {
            return expand(prk, info, length);
        } finally {
            Arrays.fill(prk, (byte) 0);
        }
    }

    public static SecretKey deriveComponentKey(
            byte[] dek,
            byte[] componentSalt,
            byte[] sstableId,
            String componentId,
            byte cipherSuiteId) {
        validateKeyInputs(dek, componentSalt, sstableId, componentId);
        byte[] componentIdUtf8 = componentId.getBytes(StandardCharsets.UTF_8);
        if (componentIdUtf8.length > 65535) {
            throw new IllegalArgumentException("componentId UTF-8 length exceeds uint16 max");
        }
        ByteBuffer info = ByteBuffer.allocate(
                COMP_INFO_PREFIX.length
                        + EncryptionFormat.SSTABLE_ID_BYTES
                        + 2
                        + componentIdUtf8.length
                        + 1)
                .order(ByteOrder.BIG_ENDIAN);
        info.put(COMP_INFO_PREFIX);
        info.put(sstableId);
        info.putShort((short) componentIdUtf8.length);
        info.put(componentIdUtf8);
        info.put(cipherSuiteId);

        byte[] derived = deriveKey(dek, componentSalt, info.array(), EncryptionFormat.DEK_BYTES);
        try {
            return new SecretKeySpec(derived, "AES");
        } finally {
            Arrays.fill(derived, (byte) 0);
        }
    }

    public static SecretKey deriveMetadataKey(byte[] dek, byte[] sstableId) {
        if (dek == null || dek.length != EncryptionFormat.DEK_BYTES) {
            throw new IllegalArgumentException("DEK must be 32 bytes");
        }
        if (sstableId == null || sstableId.length != EncryptionFormat.SSTABLE_ID_BYTES) {
            throw new IllegalArgumentException("sstableId must be 16 bytes");
        }
        byte[] info = new byte[META_INFO_PREFIX.length + sstableId.length];
        System.arraycopy(META_INFO_PREFIX, 0, info, 0, META_INFO_PREFIX.length);
        System.arraycopy(sstableId, 0, info, META_INFO_PREFIX.length, sstableId.length);

        byte[] derived = deriveKey(dek, sstableId, info, EncryptionFormat.DEK_BYTES);
        try {
            return new SecretKeySpec(derived, HMAC_ALGORITHM);
        } finally {
            Arrays.fill(derived, (byte) 0);
        }
    }

    private static void validateKeyInputs(byte[] dek, byte[] componentSalt, byte[] sstableId, String componentId) {
        if (dek == null || dek.length != EncryptionFormat.DEK_BYTES) {
            throw new IllegalArgumentException("DEK must be 32 bytes");
        }
        if (componentSalt == null || componentSalt.length != EncryptionFormat.SALT_BYTES) {
            throw new IllegalArgumentException("componentSalt must be 16 bytes");
        }
        if (sstableId == null || sstableId.length != EncryptionFormat.SSTABLE_ID_BYTES) {
            throw new IllegalArgumentException("sstableId must be 16 bytes");
        }
        Objects.requireNonNull(componentId, "componentId");
    }
}