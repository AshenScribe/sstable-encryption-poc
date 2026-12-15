package org.bench.sstable.encryption;

import org.bench.sstable.encryption.CryptoProviders;
import org.bench.sstable.encryption.EncryptionFormat;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Provider;
import java.util.Arrays;
import java.util.Objects;

/**
 * Stateful, single-thread AES-256-GCM codec for fixed-slot records with heap, direct ByteBuffer,
 * and heap-staged direct ByteBuffer variants.
 */
public final class RecordCodec {

    private final EncryptionFormat format;
    private final SecretKey key;
    private final byte[] sstableId;
    private final byte[] componentIdUtf8;
    private final byte[] componentSalt;
    private final byte cipherSuiteId;
    private final Cipher cipher;

    private final byte[] nonceScratch = new byte[EncryptionFormat.NONCE_BYTES];
    private final byte[] aadScratch;
    private final byte[] plaintextScratchHeap;
    private final byte[] slotScratchHeap;
    private final ByteBuffer plaintextScratchDirect;
    private final byte[] decryptStagingHeap;
    private final ByteBuffer decryptStagingDirect;

    private long lastEncryptedRecordIndex = -1L;

    public RecordCodec(
            EncryptionFormat format,
            SecretKey componentKey,
            byte[] sstableId,
            String componentId,
            byte[] componentSalt,
            byte cipherSuiteId,
            Provider provider) {
        this.format = Objects.requireNonNull(format, "format");
        this.key = Objects.requireNonNull(componentKey, "componentKey");
        if (sstableId == null || sstableId.length != EncryptionFormat.SSTABLE_ID_BYTES) {
            throw new IllegalArgumentException("sstableId must be 16 bytes");
        }
        if (componentSalt == null || componentSalt.length != EncryptionFormat.SALT_BYTES) {
            throw new IllegalArgumentException("componentSalt must be 16 bytes");
        }
        Objects.requireNonNull(componentId, "componentId");

        this.sstableId = sstableId.clone();
        this.componentIdUtf8 = componentId.getBytes(StandardCharsets.UTF_8);
        if (this.componentIdUtf8.length > 65535) {
            throw new IllegalArgumentException("componentId UTF-8 length exceeds uint16");
        }
        this.componentSalt = componentSalt.clone();
        this.cipherSuiteId = cipherSuiteId;
        this.cipher = CryptoProviders.newGcmCipher(provider);

        int ptSize = format.plaintextRecordSize();
        int slotSize = format.physicalSlotSize();
        this.aadScratch = new byte[EncryptionFormat.aadLength(this.componentIdUtf8)];
        this.plaintextScratchHeap = new byte[ptSize];
        this.slotScratchHeap = new byte[slotSize];
        this.plaintextScratchDirect = ByteBuffer.allocateDirect(ptSize);
        this.decryptStagingHeap = new byte[ptSize];
        this.decryptStagingDirect = ByteBuffer.allocateDirect(ptSize);
    }

    public EncryptionFormat format() {
        return format;
    }

    public String providerName() {
        return cipher.getProvider().getName();
    }

    public void encryptHeap(
            byte[] plaintext,
            int ptOffset,
            int validPlaintextLen,
            long recordIndex,
            byte[] outSlot,
            int outOffset) throws GeneralSecurityException {
        Objects.requireNonNull(plaintext, "plaintext");
        Objects.requireNonNull(outSlot, "outSlot");
        int ptSize = format.plaintextRecordSize();
        int slotSize = format.physicalSlotSize();
        validateEncryptArgs(validPlaintextLen, recordIndex);
        if (ptOffset < 0 || ptOffset + validPlaintextLen > plaintext.length) {
            throw new IndexOutOfBoundsException("plaintext range out of bounds");
        }
        if (outOffset < 0 || outOffset + slotSize > outSlot.length) {
            throw new IndexOutOfBoundsException("outSlot range out of bounds");
        }

        byte[] inputBuf;
        int inputOff;
        if (validPlaintextLen == ptSize) {
            inputBuf = plaintext;
            inputOff = ptOffset;
        } else {
            Arrays.fill(plaintextScratchHeap, (byte) 0);
            System.arraycopy(plaintext, ptOffset, plaintextScratchHeap, 0, validPlaintextLen);
            inputBuf = plaintextScratchHeap;
            inputOff = 0;
        }

        prepareCipher(Cipher.ENCRYPT_MODE, recordIndex, validPlaintextLen);
        int written = cipher.doFinal(inputBuf, inputOff, ptSize, outSlot, outOffset);
        if (written != slotSize) {
            throw new IllegalStateException("Unexpected encrypted slot size: " + written);
        }
        lastEncryptedRecordIndex = recordIndex;
    }

    public void encryptDirect(
            ByteBuffer plaintext,
            int validPlaintextLen,
            long recordIndex,
            ByteBuffer outSlot) throws GeneralSecurityException {
        Objects.requireNonNull(plaintext, "plaintext");
        Objects.requireNonNull(outSlot, "outSlot");
        int ptSize = format.plaintextRecordSize();
        int slotSize = format.physicalSlotSize();
        validateEncryptArgs(validPlaintextLen, recordIndex);
        if (plaintext.remaining() < validPlaintextLen) {
            throw new IllegalArgumentException("plaintext remaining < validPlaintextLen");
        }
        if (outSlot.remaining() < slotSize) {
            throw new IllegalArgumentException("outSlot remaining < physicalSlotSize");
        }

        ByteBuffer inputBuf;
        int origLimit = plaintext.limit();
        if (validPlaintextLen == ptSize) {
            plaintext.limit(plaintext.position() + ptSize);
            inputBuf = plaintext;
        } else {
            plaintextScratchDirect.clear();
            plaintext.limit(plaintext.position() + validPlaintextLen);
            plaintextScratchDirect.put(plaintext);
            while (plaintextScratchDirect.hasRemaining()) {
                plaintextScratchDirect.put((byte) 0);
            }
            plaintextScratchDirect.flip();
            inputBuf = plaintextScratchDirect;
        }

        try {
            prepareCipher(Cipher.ENCRYPT_MODE, recordIndex, validPlaintextLen);
            int written = cipher.doFinal(inputBuf, outSlot);
            if (written != slotSize) {
                throw new IllegalStateException("Unexpected encrypted slot size: " + written);
            }
            lastEncryptedRecordIndex = recordIndex;
        } finally {
            plaintext.limit(origLimit);
        }
    }

    public void encryptDirectStaged(
            ByteBuffer plaintext,
            int validPlaintextLen,
            long recordIndex,
            ByteBuffer outSlot) throws GeneralSecurityException {
        Objects.requireNonNull(plaintext, "plaintext");
        Objects.requireNonNull(outSlot, "outSlot");
        int ptSize = format.plaintextRecordSize();
        int slotSize = format.physicalSlotSize();
        validateEncryptArgs(validPlaintextLen, recordIndex);
        if (plaintext.remaining() < validPlaintextLen) {
            throw new IllegalArgumentException("plaintext remaining < validPlaintextLen");
        }
        if (outSlot.remaining() < slotSize) {
            throw new IllegalArgumentException("outSlot remaining < physicalSlotSize");
        }

        plaintext.get(plaintextScratchHeap, 0, validPlaintextLen);
        if (validPlaintextLen < ptSize) {
            Arrays.fill(plaintextScratchHeap, validPlaintextLen, ptSize, (byte) 0);
        }

        prepareCipher(Cipher.ENCRYPT_MODE, recordIndex, validPlaintextLen);
        int written = cipher.doFinal(plaintextScratchHeap, 0, ptSize, slotScratchHeap, 0);
        if (written != slotSize) {
            throw new IllegalStateException("Unexpected encrypted slot size: " + written);
        }
        outSlot.put(slotScratchHeap, 0, slotSize);
        lastEncryptedRecordIndex = recordIndex;
    }

    public int decryptHeap(
            byte[] slot,
            int slotOffset,
            long recordIndex,
            int validPlaintextLen,
            byte[] outPlaintext,
            int outOffset) throws GeneralSecurityException {
        Objects.requireNonNull(slot, "slot");
        Objects.requireNonNull(outPlaintext, "outPlaintext");
        int ptSize = format.plaintextRecordSize();
        int slotSize = format.physicalSlotSize();
        validateDecryptArgs(validPlaintextLen, recordIndex);
        if (slotOffset < 0 || slotOffset + slotSize > slot.length) {
            throw new IndexOutOfBoundsException("slot range out of bounds");
        }
        if (outOffset < 0 || outOffset + validPlaintextLen > outPlaintext.length) {
            throw new IndexOutOfBoundsException("outPlaintext range out of bounds");
        }

        try {
            prepareCipher(Cipher.DECRYPT_MODE, recordIndex, validPlaintextLen);
            int written = cipher.doFinal(slot, slotOffset, slotSize, decryptStagingHeap, 0);
            if (written != ptSize) {
                throw new AEADBadTagException("Unexpected decrypted record size: " + written);
            }
            System.arraycopy(decryptStagingHeap, 0, outPlaintext, outOffset, validPlaintextLen);
            return validPlaintextLen;
        } catch (GeneralSecurityException e) {
            Arrays.fill(decryptStagingHeap, (byte) 0);
            throw e;
        }
    }

    public int decryptDirect(
            ByteBuffer slot,
            long recordIndex,
            int validPlaintextLen,
            ByteBuffer outPlaintext) throws GeneralSecurityException {
        Objects.requireNonNull(slot, "slot");
        Objects.requireNonNull(outPlaintext, "outPlaintext");
        int ptSize = format.plaintextRecordSize();
        int slotSize = format.physicalSlotSize();
        validateDecryptArgs(validPlaintextLen, recordIndex);
        if (slot.remaining() < slotSize) {
            throw new IllegalArgumentException("slot remaining < physicalSlotSize");
        }
        if (outPlaintext.remaining() < validPlaintextLen) {
            throw new IllegalArgumentException("outPlaintext remaining < validPlaintextLen");
        }

        int origLimit = slot.limit();
        slot.limit(slot.position() + slotSize);
        decryptStagingDirect.clear();
        try {
            prepareCipher(Cipher.DECRYPT_MODE, recordIndex, validPlaintextLen);
            int written = cipher.doFinal(slot, decryptStagingDirect);
            if (written != ptSize) {
                throw new AEADBadTagException("Unexpected decrypted record size: " + written);
            }
            decryptStagingDirect.flip();
            decryptStagingDirect.limit(validPlaintextLen);
            outPlaintext.put(decryptStagingDirect);
            return validPlaintextLen;
        } catch (GeneralSecurityException e) {
            zeroDirectBuffer(decryptStagingDirect);
            throw e;
        } finally {
            slot.limit(origLimit);
        }
    }

    public int decryptDirectStaged(
            ByteBuffer slot,
            long recordIndex,
            int validPlaintextLen,
            ByteBuffer outPlaintext) throws GeneralSecurityException {
        Objects.requireNonNull(slot, "slot");
        Objects.requireNonNull(outPlaintext, "outPlaintext");
        int ptSize = format.plaintextRecordSize();
        int slotSize = format.physicalSlotSize();
        validateDecryptArgs(validPlaintextLen, recordIndex);
        if (slot.remaining() < slotSize) {
            throw new IllegalArgumentException("slot remaining < physicalSlotSize");
        }
        if (outPlaintext.remaining() < validPlaintextLen) {
            throw new IllegalArgumentException("outPlaintext remaining < validPlaintextLen");
        }

        slot.get(slotScratchHeap, 0, slotSize);
        try {
            prepareCipher(Cipher.DECRYPT_MODE, recordIndex, validPlaintextLen);
            int written = cipher.doFinal(slotScratchHeap, 0, slotSize, decryptStagingHeap, 0);
            if (written != ptSize) {
                throw new AEADBadTagException("Unexpected decrypted record size: " + written);
            }
            outPlaintext.put(decryptStagingHeap, 0, validPlaintextLen);
            return validPlaintextLen;
        } catch (GeneralSecurityException e) {
            Arrays.fill(decryptStagingHeap, (byte) 0);
            throw e;
        }
    }

    private void prepareCipher(int mode, long recordIndex, int validPlaintextLen) throws GeneralSecurityException {
        EncryptionFormat.writeNonce(recordIndex, nonceScratch);
        EncryptionFormat.writeAad(
                aadScratch,
                sstableId,
                componentIdUtf8,
                componentSalt,
                recordIndex,
                validPlaintextLen,
                cipherSuiteId);
        cipher.init(mode, key, new GCMParameterSpec(EncryptionFormat.TAG_BITS, nonceScratch));
        cipher.updateAAD(aadScratch);
    }

    private void validateEncryptArgs(int validPlaintextLen, long recordIndex) {
        if (validPlaintextLen < 0 || validPlaintextLen > format.plaintextRecordSize()) {
            throw new IllegalArgumentException("validPlaintextLen out of range: " + validPlaintextLen);
        }
        if (recordIndex < 0 || recordIndex >= EncryptionFormat.MAX_RECORDS_PER_KEY) {
            throw new IllegalArgumentException("recordIndex out of GCM key limit: " + recordIndex);
        }
        if (recordIndex <= lastEncryptedRecordIndex) {
            throw new IllegalStateException(
                    "Refusing nonce reuse: recordIndex " + recordIndex
                            + " must be > lastEncryptedRecordIndex " + lastEncryptedRecordIndex);
        }
    }

    private void validateDecryptArgs(int validPlaintextLen, long recordIndex) {
        if (validPlaintextLen < 0 || validPlaintextLen > format.plaintextRecordSize()) {
            throw new IllegalArgumentException("validPlaintextLen out of range: " + validPlaintextLen);
        }
        if (recordIndex < 0 || recordIndex >= EncryptionFormat.MAX_RECORDS_PER_KEY) {
            throw new IllegalArgumentException("recordIndex out of range: " + recordIndex);
        }
    }

    private static void zeroDirectBuffer(ByteBuffer buf) {
        buf.clear();
        while (buf.hasRemaining()) {
            buf.put((byte) 0);
        }
        buf.clear();
    }
}