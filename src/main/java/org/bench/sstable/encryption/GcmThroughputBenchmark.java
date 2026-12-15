package org.bench.sstable.encryption;

import org.openjdk.jmh.annotations.AuxCounters;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Level;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Warmup;
import org.openjdk.jmh.infra.Blackhole;

import javax.crypto.SecretKey;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.Provider;
import java.util.SplittableRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Measures per-record AES-256-GCM encrypt and decrypt throughput across record sizes,
 * HEAP vs DIRECT vs DIRECT_STAGED, thread counts (-t), and optional ACCP vs default JDK provider.
 */
@BenchmarkMode(Mode.Throughput)
@OutputTimeUnit(TimeUnit.SECONDS)
@Warmup(iterations = 5, time = 2, timeUnit = TimeUnit.SECONDS)
@Measurement(iterations = 5, time = 2, timeUnit = TimeUnit.SECONDS)
@Fork(1)
public class GcmThroughputBenchmark {

    private static final int PRE_ENCRYPTED_RING_SIZE = 1024;
    private static final AtomicInteger THREAD_SEQ = new AtomicInteger();

    public enum BufferMode {
        HEAP,
        DIRECT,
        DIRECT_STAGED
    }

    @State(Scope.Thread)
    @AuxCounters(AuxCounters.Type.OPERATIONS)
    public static class ThroughputCounters {
        public long bytesProcessed;

        public double megabytesPerSec() {
            return bytesProcessed / 1_000_000.0;
        }
    }

    @State(Scope.Thread)
    public static class ThreadState {

        @Param({"4096", "16384", "65536"})
        public int slotSize;

        @Param({"HEAP", "DIRECT", "DIRECT_STAGED"})
        public String bufferMode;

        @Param({"DEFAULT_JDK"})
        public String provider;

        EncryptionFormat format;
        BufferMode mode;
        Provider jceProvider;
        byte[] sstableId;
        byte[] componentSalt;
        byte[] dek;
        SecretKey kComp;
        RecordCodec codec;

        byte[] plainHeap;
        byte[] slotHeap;
        byte[][] encryptedRingHeap;

        ByteBuffer plainDirect;
        ByteBuffer slotDirect;
        ByteBuffer[] encryptedRingDirect;

        long encryptRecordIndex;
        long decryptCursor;
        SplittableRandom rng;

        @Setup(Level.Trial)
        public void setup() throws GeneralSecurityException {
            int tid = THREAD_SEQ.getAndIncrement();
            this.rng = new SplittableRandom(1000L + tid);
            this.format = EncryptionFormat.forSlotSize(slotSize);
            this.mode = BufferMode.valueOf(bufferMode.toUpperCase());

            if ("ACCP".equalsIgnoreCase(provider)) {
                if (!CryptoProviders.isAccpAvailable()) {
                    throw new IllegalStateException("ACCP requested but not available on classpath");
                }
                this.jceProvider = CryptoProviders.getAccpProvider();
            } else {
                this.jceProvider = null;
            }

            this.dek = new byte[EncryptionFormat.DEK_BYTES];
            this.sstableId = new byte[EncryptionFormat.SSTABLE_ID_BYTES];
            this.componentSalt = new byte[EncryptionFormat.SALT_BYTES];
            rng.nextBytes(dek);
            rng.nextBytes(sstableId);
            rng.nextBytes(componentSalt);
            initCodec();

            int ptSize = format.plaintextRecordSize();
            this.plainHeap = new byte[ptSize];
            rng.nextBytes(plainHeap);
            this.slotHeap = new byte[slotSize];

            this.plainDirect = ByteBuffer.allocateDirect(ptSize);
            this.plainDirect.put(plainHeap);
            this.plainDirect.flip();
            this.slotDirect = ByteBuffer.allocateDirect(slotSize);

            RecordCodec ringEncoder = new RecordCodec(
                    format, kComp, sstableId, "Data.db", componentSalt,
                    EncryptionFormat.DEFAULT_CIPHER_SUITE_ID, jceProvider);
            this.encryptedRingHeap = new byte[PRE_ENCRYPTED_RING_SIZE][slotSize];
            this.encryptedRingDirect = new ByteBuffer[PRE_ENCRYPTED_RING_SIZE];
            for (int i = 0; i < PRE_ENCRYPTED_RING_SIZE; i++) {
                byte[] tmpPlain = new byte[ptSize];
                rng.nextBytes(tmpPlain);
                ringEncoder.encryptHeap(tmpPlain, 0, ptSize, i, encryptedRingHeap[i], 0);
                ByteBuffer db = ByteBuffer.allocateDirect(slotSize);
                db.put(encryptedRingHeap[i]);
                db.flip();
                encryptedRingDirect[i] = db;
            }
            this.encryptRecordIndex = PRE_ENCRYPTED_RING_SIZE;
            this.decryptCursor = 0;
        }

        private void initCodec() {
            this.kComp = HkdfSha256.deriveComponentKey(
                    dek, componentSalt, sstableId, "Data.db", EncryptionFormat.DEFAULT_CIPHER_SUITE_ID);
            this.codec = new RecordCodec(
                    format, kComp, sstableId, "Data.db", componentSalt,
                    EncryptionFormat.DEFAULT_CIPHER_SUITE_ID, jceProvider);
        }

        long nextEncryptIndex() {
            if (encryptRecordIndex >= EncryptionFormat.MAX_RECORDS_PER_KEY - 1) {
                rng.nextBytes(componentSalt);
                initCodec();
                encryptRecordIndex = 0;
            }
            return encryptRecordIndex++;
        }
    }

    @Benchmark
    public void encrypt(ThreadState state, ThroughputCounters counters, Blackhole bh) throws GeneralSecurityException {
        int ptSize = state.format.plaintextRecordSize();
        long idx = state.nextEncryptIndex();
        switch (state.mode) {
            case HEAP -> {
                state.codec.encryptHeap(state.plainHeap, 0, ptSize, idx, state.slotHeap, 0);
                bh.consume(state.slotHeap);
            }
            case DIRECT -> {
                state.plainDirect.clear();
                state.slotDirect.clear();
                state.codec.encryptDirect(state.plainDirect, ptSize, idx, state.slotDirect);
                bh.consume(state.slotDirect);
            }
            case DIRECT_STAGED -> {
                state.plainDirect.clear();
                state.slotDirect.clear();
                state.codec.encryptDirectStaged(state.plainDirect, ptSize, idx, state.slotDirect);
                bh.consume(state.slotDirect);
            }
        }
        counters.bytesProcessed += ptSize;
    }

    @Benchmark
    public void decrypt(ThreadState state, ThroughputCounters counters, Blackhole bh) throws GeneralSecurityException {
        int ptSize = state.format.plaintextRecordSize();
        int idx = (int) (state.decryptCursor++ & (PRE_ENCRYPTED_RING_SIZE - 1));
        switch (state.mode) {
            case HEAP -> {
                int len = state.codec.decryptHeap(
                        state.encryptedRingHeap[idx], 0, idx, ptSize, state.plainHeap, 0);
                bh.consume(len);
                bh.consume(state.plainHeap);
            }
            case DIRECT -> {
                ByteBuffer enc = state.encryptedRingDirect[idx];
                enc.clear();
                state.plainDirect.clear();
                int len = state.codec.decryptDirect(enc, idx, ptSize, state.plainDirect);
                bh.consume(len);
                bh.consume(state.plainDirect);
            }
            case DIRECT_STAGED -> {
                ByteBuffer enc = state.encryptedRingDirect[idx];
                enc.clear();
                state.plainDirect.clear();
                int len = state.codec.decryptDirectStaged(enc, idx, ptSize, state.plainDirect);
                bh.consume(len);
                bh.consume(state.plainDirect);
            }
        }
        counters.bytesProcessed += ptSize;
    }
}