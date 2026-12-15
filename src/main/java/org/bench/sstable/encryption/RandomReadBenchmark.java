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
import org.openjdk.jmh.annotations.TearDown;
import org.openjdk.jmh.annotations.Warmup;
import org.openjdk.jmh.infra.Blackhole;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.Provider;
import java.security.SecureRandom;
import java.util.Locale;
import java.util.SplittableRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Measures logical read latency, read amplification, cache behavior, and combined memory footprint.
 */
@BenchmarkMode(Mode.SampleTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Warmup(iterations = 3, time = 3, timeUnit = TimeUnit.SECONDS)
@Measurement(iterations = 5, time = 5, timeUnit = TimeUnit.SECONDS)
@Fork(1)
public class RandomReadBenchmark {

    private static final AtomicInteger THREAD_SEQ = new AtomicInteger();

    public enum PageCacheMode {
        WARM,
        COLD
    }

    @State(Scope.Benchmark)
    public static class FileState {

        @Param({"65536"})
        public int slotSize;

        @Param({"100", "1024", "4096", "MIXED"})
        public String readSize;

        @Param({"UNIFORM", "HOTSET_80_20", "ZIPFIAN", "SEQUENTIAL"})
        public String distribution;

        @Param({"0", "16777216", "67108864", "268435456"})
        public long cacheBytes;

        @Param({"BUFFERED", "DIRECT"})
        public String ioMode;

        @Param({"WARM"})
        public String pageCacheMode;

        @Param({"DIRECT_BUFFER"})
        public String cryptoMode;

        @Param({"DEFAULT_JDK"})
        public String provider;

        EncryptionFormat format;
        long fileBytes;
        Path dataFile;
        ReadDistribution.Pattern distPattern;
        EncryptedFileReader.IoMode parsedIoMode;
        PageCacheMode parsedPageCacheMode;
        EncryptedFileReader.CryptoMode parsedCryptoMode;
        String dropCacheCmd;
        boolean mixedSizes;
        int fixedReadSize;

        RecordCache cache;
        EncryptedFileReader reader;
        MemoryFootprint.Snapshot baselineMemory;

        @Setup(Level.Trial)
        public void setup() throws Exception {
            Path dir = Path.of(System.getProperty("readbench.dir", "bench-data"));
            Files.createDirectories(dir);
            this.fileBytes = Long.getLong("readbench.fileBytes", 1L << 30);
            boolean recreate = Boolean.getBoolean("readbench.recreate");

            this.format = EncryptionFormat.forSlotSize(slotSize);
            this.distPattern = ReadDistribution.Pattern.parse(distribution);
            this.parsedIoMode = EncryptedFileReader.IoMode.valueOf(ioMode.toUpperCase(Locale.ROOT));
            this.parsedPageCacheMode = PageCacheMode.valueOf(pageCacheMode.toUpperCase(Locale.ROOT));
            this.parsedCryptoMode = EncryptedFileReader.CryptoMode.valueOf(cryptoMode.toUpperCase(Locale.ROOT));
            this.dropCacheCmd = System.getProperty("readbench.dropCacheCmd", "").trim();

            if ("MIXED".equalsIgnoreCase(readSize)) {
                this.mixedSizes = true;
                this.fixedReadSize = ReadDistribution.MAX_MIXED_READ_SIZE;
            } else {
                this.mixedSizes = false;
                this.fixedReadSize = Integer.parseInt(readSize);
            }

            Provider jceProvider = null;
            if ("ACCP".equalsIgnoreCase(provider)) {
                if (!CryptoProviders.isAccpAvailable()) {
                    throw new IllegalStateException("ACCP requested but not available on classpath");
                }
                jceProvider = CryptoProviders.getAccpProvider();
            }

            this.dataFile = dir.resolve("readbench-" + slotSize + "-" + fileBytes + ".db");
            Path metaFile = FileMetadata.defaultMetaPath(dataFile);
            Path dekFile = dir.resolve("readbench-" + slotSize + "-" + fileBytes + ".dek");

            byte[] dek = ensureFile(dataFile, metaFile, dekFile, fileBytes, format, jceProvider, recreate);

            if (parsedIoMode == EncryptedFileReader.IoMode.BUFFERED) {
                if (parsedPageCacheMode == PageCacheMode.WARM) {
                    prewarmOsPageCache(dataFile);
                } else if (dropCacheCmd.isEmpty()) {
                    throw new IllegalStateException(
                            "pageCacheMode=COLD with ioMode=BUFFERED requires -Dreadbench.dropCacheCmd=... "
                                    + "(or use ioMode=DIRECT to bypass OS page cache without root).");
                }
            }

            this.baselineMemory = MemoryFootprint.capture(null);
            this.cache = cacheBytes > 0 ? new RecordCache(format, cacheBytes) : null;
            this.reader = EncryptedFileReader.open(
                    dataFile, metaFile, dek, cache, jceProvider, parsedIoMode, parsedCryptoMode);
        }

        @Setup(Level.Iteration)
        public void prepareIteration() throws Exception {
            if (parsedIoMode == EncryptedFileReader.IoMode.BUFFERED
                    && parsedPageCacheMode == PageCacheMode.COLD
                    && !dropCacheCmd.isEmpty()) {
                runDropCacheCommand(dropCacheCmd, dataFile);
                if (cache != null) {
                    cache.clear();
                }
            }
        }

        @TearDown(Level.Trial)
        public void teardown() throws IOException {
            MemoryFootprint.Snapshot after = MemoryFootprint.capture(cache);
            System.out.println("\n" + after.formatLine("EndOfTrial", baselineMemory));
            if (reader != null) {
                reader.close();
            }
            if (cache != null) {
                System.out.printf(Locale.ROOT,
                        "[RecordCache Summary] slot=%d, maxBytes=%d, entries=%d, hits=%d, misses=%d, hitRate=%.4f, evictions=%d%n",
                        slotSize, cache.maxBytes(), cache.entryCount(),
                        cache.hits(), cache.misses(), cache.hitRate(), cache.evictions());
            }
        }

        private static byte[] ensureFile(
                Path dataFile,
                Path metaFile,
                Path dekFile,
                long fileBytes,
                EncryptionFormat format,
                Provider provider,
                boolean recreate) throws IOException {
            if (!recreate && Files.exists(dataFile) && Files.exists(metaFile) && Files.exists(dekFile)) {
                byte[] dek = Files.readAllBytes(dekFile);
                if (dek.length == EncryptionFormat.DEK_BYTES) {
                    FileMetadata meta = FileMetadata.readAndVerify(metaFile, dek);
                    if (meta.logicalLength() == fileBytes
                            && meta.format().physicalSlotSize() == format.physicalSlotSize()
                            && Files.size(dataFile) == meta.physicalLength()) {
                        return dek;
                    }
                }
            }
            SecureRandom sr = new SecureRandom();
            byte[] dek = new byte[EncryptionFormat.DEK_BYTES];
            byte[] sstableId = new byte[EncryptionFormat.SSTABLE_ID_BYTES];
            byte[] salt = new byte[EncryptionFormat.SALT_BYTES];
            sr.nextBytes(dek);
            sr.nextBytes(sstableId);
            sr.nextBytes(salt);

            SplittableRandom rng = new SplittableRandom(7777L);
            byte[] chunk = new byte[1 << 20];
            try (EncryptedFileWriter writer = new EncryptedFileWriter(
                    dataFile, metaFile, dek, sstableId, "Data.db", salt,
                    EncryptionFormat.DEFAULT_CIPHER_SUITE_ID, format, provider)) {
                long remaining = fileBytes;
                while (remaining > 0) {
                    rng.nextBytes(chunk);
                    int n = (int) Math.min(chunk.length, remaining);
                    writer.write(chunk, 0, n);
                    remaining -= n;
                }
                writer.finish(true);
            }
            Files.write(dekFile, dek);
            return dek;
        }

        private static void prewarmOsPageCache(Path dataFile) throws IOException {
            ByteBuffer buf = ByteBuffer.allocateDirect(1 << 20);
            try (FileChannel ch = FileChannel.open(dataFile, StandardOpenOption.READ)) {
                while (ch.read(buf) >= 0) {
                    buf.clear();
                }
            }
        }

        private static void runDropCacheCommand(String cmdTemplate, Path dataFile)
                throws IOException, InterruptedException {
            String cmd = cmdTemplate.replace("%FILE%", dataFile.toAbsolutePath().toString());
            Process p = new ProcessBuilder("sh", "-c", cmd).inheritIO().start();
            int exit = p.waitFor();
            if (exit != 0) {
                throw new IOException("Drop-cache command failed with exit code " + exit + ": " + cmd);
            }
        }
    }

    @State(Scope.Thread)
    @AuxCounters(AuxCounters.Type.EVENTS)
    public static class ThreadReadState {
        public long logicalBytesRead;
        public long bytesDecrypted;
        public long physicalBytesRead;
        public long cacheHits;
        public long cacheMisses;

        public double readAmplification() {
            return logicalBytesRead == 0 ? 0.0 : (double) bytesDecrypted / logicalBytesRead;
        }

        int threadId = -1;
        SplittableRandom rng;
        ReadDistribution dist;
        ByteBuffer dst;
        EncryptedFileReader.ReadStats stats;

        @Setup(Level.Iteration)
        public void setupIteration(FileState fileState) {
            if (threadId < 0) {
                threadId = THREAD_SEQ.getAndIncrement();
            }
            if (rng == null) {
                rng = new SplittableRandom(42L + threadId);
            }
            if (dist == null) {
                long seqStart = (fileState.fileBytes / 16L) * threadId;
                int zipfUnit = Integer.getInteger("readbench.zipfUnitBytes", ReadDistribution.DEFAULT_ZIPF_UNIT_BYTES);
                dist = new ReadDistribution(
                        fileState.distPattern,
                        fileState.fileBytes,
                        zipfUnit,
                        seqStart);
            }
            int cap = fileState.mixedSizes ? ReadDistribution.MAX_MIXED_READ_SIZE : fileState.fixedReadSize;
            if (dst == null || dst.capacity() != cap) {
                dst = ByteBuffer.allocateDirect(cap);
            }
            stats = new EncryptedFileReader.ReadStats();
        }

        @TearDown(Level.Iteration)
        public void flushCounters() {
            logicalBytesRead = stats.logicalBytesRead;
            bytesDecrypted = stats.bytesDecrypted;
            physicalBytesRead = stats.physicalBytesRead;
            cacheHits = stats.cacheHits;
            cacheMisses = stats.cacheMisses;
        }
    }

    @Benchmark
    public void randomRead(FileState fileState, ThreadReadState threadState, Blackhole bh) throws IOException {
        int len = fileState.mixedSizes
                ? ReadDistribution.sampleMixedReadSize(threadState.rng)
                : fileState.fixedReadSize;
        long offset = threadState.dist.nextOffset(threadState.rng, len);

        threadState.dst.position(0).limit(len);
        int read = fileState.reader.read(offset, threadState.dst, threadState.stats);
        bh.consume(read);
        bh.consume(threadState.dst);
    }
}