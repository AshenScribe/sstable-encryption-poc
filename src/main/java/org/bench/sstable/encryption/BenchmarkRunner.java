package org.bench.sstable.encryption;

import org.openjdk.jmh.profile.GCProfiler;
import org.openjdk.jmh.results.Result;
import org.openjdk.jmh.results.RunResult;
import org.openjdk.jmh.results.format.ResultFormatType;
import org.openjdk.jmh.runner.Runner;
import org.openjdk.jmh.runner.options.ChainedOptionsBuilder;
import org.openjdk.jmh.runner.options.OptionsBuilder;
import org.openjdk.jmh.runner.options.TimeValue;

import java.nio.file.Path;
import java.util.Collection;
import java.util.Locale;
import java.util.Map;

/**
 * Guided JMH launcher with presets for gcm, distributions, storage, crypto-read, or all.
 */
public final class BenchmarkRunner {

    public static void main(String[] args) throws Exception {
        String bench = "all";
        String threadsArg = "1";
        String accpArg = "auto";
        String csvPath = null;
        boolean quick = false;
        boolean gcProf = true;

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--bench" -> bench = args[++i];
                case "--threads" -> threadsArg = args[++i];
                case "--accp" -> accpArg = args[++i];
                case "--csv" -> csvPath = args[++i];
                case "--quick" -> quick = true;
                case "--gc" -> gcProf = Boolean.parseBoolean(args[++i]);
                case "--dir" -> System.setProperty("readbench.dir", args[++i]);
                case "--file-bytes" -> System.setProperty("readbench.fileBytes", args[++i]);
                case "--drop-cache-cmd" -> System.setProperty("readbench.dropCacheCmd", args[++i]);
                default -> throw new IllegalArgumentException("Unknown option: " + args[i]);
            }
        }

        Path targetDir = Path.of(System.getProperty("readbench.dir", "bench-data"));
        EnvironmentReport.print(targetDir);

        boolean runAccp = switch (accpArg.toLowerCase(Locale.ROOT)) {
            case "auto" -> CryptoProviders.isAccpAvailable();
            case "true" -> {
                if (!CryptoProviders.isAccpAvailable()) {
                    throw new IllegalStateException("--accp true requested, but ACCP is not on classpath");
                }
                yield true;
            }
            case "false" -> false;
            default -> throw new IllegalArgumentException("Invalid --accp value: " + accpArg);
        };
        if (!runAccp) {
            System.out.println("ACCP not detected on classpath (or disabled); skipping ACCP comparisons.");
        }
        String[] providers = runAccp ? new String[]{"DEFAULT_JDK", "ACCP"} : new String[]{"DEFAULT_JDK"};

        String mode = bench.toLowerCase(Locale.ROOT);
        if ("all".equals(mode) || "gcm".equals(mode)) {
            for (String tStr : threadsArg.split(",")) {
                int threads = Integer.parseInt(tStr.trim());
                runGcm(threads, providers, quick, gcProf, csvPath);
            }
        }
        if ("all".equals(mode) || "distributions".equals(mode) || "read".equals(mode)) {
            runDistributions(providers, quick, gcProf, csvPath);
        }
        if ("all".equals(mode) || "storage".equals(mode)) {
            runStorage(providers, quick, gcProf, csvPath);
        }
        if ("all".equals(mode) || "crypto-read".equals(mode)) {
            runCryptoRead(providers, quick, gcProf, csvPath);
        }
    }

    private static void runGcm(
            int threads, String[] providers, boolean quick, boolean gcProf, String csvPath) throws Exception {
        ChainedOptionsBuilder opt = baseOptions(GcmThroughputBenchmark.class.getSimpleName(), threads, quick, gcProf)
                .param("provider", providers);
        if (csvPath != null) {
            opt.resultFormat(ResultFormatType.CSV).result(insertTag(csvPath, "gcm-t" + threads));
        }
        Collection<RunResult> results = new Runner(opt.build()).run();
        System.out.println("\n=== GCM Throughput Summary (threads=" + threads + ") ===");
        for (RunResult rr : results) {
            int slotSize = Integer.parseInt(rr.getParams().getParam("slotSize"));
            int ptSize = slotSize - 16;
            double opsPerSec = rr.getPrimaryResult().getScore();
            double totalMbPerSec = (opsPerSec * ptSize) / 1_000_000.0;
            double perThreadMbPerSec = totalMbPerSec / threads;
            String allocInfo = formatGcSummary(rr.getSecondaryResults());
            System.out.printf(Locale.ROOT,
                    "%s [slot=%d, buf=%s, prov=%s, t=%d]: total=%.2f MB/s, perThread=%.2f MB/s%s%n",
                    rr.getParams().getBenchmark(),
                    slotSize,
                    rr.getParams().getParam("bufferMode"),
                    rr.getParams().getParam("provider"),
                    threads,
                    totalMbPerSec,
                    perThreadMbPerSec,
                    allocInfo);
        }
    }

    private static void runDistributions(
            String[] providers, boolean quick, boolean gcProf, String csvPath) throws Exception {
        ChainedOptionsBuilder opt = baseOptions(RandomReadBenchmark.class.getSimpleName(), 1, quick, gcProf)
                .param("slotSize", "65536")
                .param("readSize", "100", "MIXED")
                .param("distribution", "UNIFORM", "HOTSET_80_20", "ZIPFIAN", "SEQUENTIAL")
                .param("cacheBytes", "0", "16777216", "67108864", "268435456")
                .param("ioMode", "BUFFERED")
                .param("pageCacheMode", "WARM")
                .param("cryptoMode", "HEAP_STAGED")
                .param("provider", providers[0]);
        if (csvPath != null) {
            opt.resultFormat(ResultFormatType.CSV).result(insertTag(csvPath, "distributions"));
        }
        printReadSummary("Random Read Distributions Summary (64 KiB slots)", new Runner(opt.build()).run());
    }

    private static void runStorage(
            String[] providers, boolean quick, boolean gcProf, String csvPath) throws Exception {
        String dropCmd = System.getProperty("readbench.dropCacheCmd", "").trim();
        boolean hasDropCmd = !dropCmd.isEmpty();
        boolean hasDirectIo = DirectIoSupport.isDirectOptionAvailable();

        String[] pageModes = hasDropCmd ? new String[]{"WARM", "COLD"} : new String[]{"WARM"};
        if (!hasDropCmd) {
            System.out.println("\n[BenchmarkRunner] -Dreadbench.dropCacheCmd not set; skipping BUFFERED COLD "
                    + "(will still benchmark O_DIRECT if supported).");
        }
        ChainedOptionsBuilder bufOpt = baseOptions(RandomReadBenchmark.class.getSimpleName(), 1, quick, gcProf)
                .param("slotSize", "65536")
                .param("readSize", "100", "4096")
                .param("distribution", "UNIFORM", "HOTSET_80_20")
                .param("cacheBytes", "0", "67108864", "268435456")
                .param("ioMode", "BUFFERED")
                .param("pageCacheMode", pageModes)
                .param("cryptoMode", "HEAP_STAGED")
                .param("provider", providers[0]);
        if (csvPath != null) {
            bufOpt.resultFormat(ResultFormatType.CSV).result(insertTag(csvPath, "storage-buffered"));
        }
        printReadSummary("Storage Behavior Summary (BUFFERED)", new Runner(bufOpt.build()).run());

        if (hasDirectIo) {
            ChainedOptionsBuilder dirOpt = baseOptions(RandomReadBenchmark.class.getSimpleName(), 1, quick, gcProf)
                    .param("slotSize", "65536")
                    .param("readSize", "100", "4096")
                    .param("distribution", "UNIFORM", "HOTSET_80_20")
                    .param("cacheBytes", "0", "67108864", "268435456")
                    .param("ioMode", "DIRECT")
                    .param("pageCacheMode", "COLD")
                    .param("cryptoMode", "HEAP_STAGED")
                    .param("provider", providers[0]);
            if (csvPath != null) {
                dirOpt.resultFormat(ResultFormatType.CSV).result(insertTag(csvPath, "storage-direct"));
            }
            try {
                printReadSummary("Storage Behavior Summary (O_DIRECT)", new Runner(dirOpt.build()).run());
            } catch (Exception e) {
                System.out.println("[BenchmarkRunner] O_DIRECT run failed/skipped: " + e.getMessage());
            }
        } else {
            System.out.println("[BenchmarkRunner] ExtendedOpenOption.DIRECT unavailable; skipping O_DIRECT.");
        }
    }

    private static void runCryptoRead(
            String[] providers, boolean quick, boolean gcProf, String csvPath) throws Exception {
        ChainedOptionsBuilder opt = baseOptions(RandomReadBenchmark.class.getSimpleName(), 1, quick, gcProf)
                .param("slotSize", "65536")
                .param("readSize", "100")
                .param("distribution", "UNIFORM")
                .param("cacheBytes", "0")
                .param("ioMode", "BUFFERED")
                .param("pageCacheMode", "WARM")
                .param("cryptoMode", "DIRECT_BUFFER", "HEAP_STAGED")
                .param("provider", providers);
        if (csvPath != null) {
            opt.resultFormat(ResultFormatType.CSV).result(insertTag(csvPath, "crypto-read"));
        }
        printReadSummary("Crypto Read Path Summary (DIRECT_BUFFER vs HEAP_STAGED)", new Runner(opt.build()).run());
    }

    private static ChainedOptionsBuilder baseOptions(String include, int threads, boolean quick, boolean gcProf) {
        ChainedOptionsBuilder opt = new OptionsBuilder()
                .include(include)
                .threads(threads)
                .forks(1);
        if (quick) {
            opt.warmupIterations(2).warmupTime(TimeValue.seconds(1))
               .measurementIterations(3).measurementTime(TimeValue.seconds(1));
        }
        if (gcProf) {
            opt.addProfiler(GCProfiler.class);
        }
        return opt;
    }

    @SuppressWarnings("rawtypes")
    private static void printReadSummary(String title, Collection<RunResult> results) {
        System.out.println("\n=== " + title + " ===");
        for (RunResult rr : results) {
            Result<?> primary = rr.getPrimaryResult();
            double avgUs = primary.getStatistics().getMean();
            double p99Us = primary.getStatistics().getPercentile(99.0);
            Map<String, Result> sec = rr.getSecondaryResults();

            double trueReadAmp = Double.NaN;
            if (sec.containsKey("bytesDecrypted") && sec.containsKey("logicalBytesRead")) {
                double dec = sec.get("bytesDecrypted").getScore();
                double log = sec.get("logicalBytesRead").getScore();
                if (log > 0) {
                    trueReadAmp = dec / log;
                }
            }
            double hitRate = Double.NaN;
            if (sec.containsKey("cacheHits") && sec.containsKey("cacheMisses")) {
                double hits = sec.get("cacheHits").getScore();
                double misses = sec.get("cacheMisses").getScore();
                if (hits + misses > 0) {
                    hitRate = hits / (hits + misses);
                }
            }
            System.out.printf(Locale.ROOT,
                    "[slot=%s, read=%s, dist=%s, cache=%s, io=%s/%s, crypto=%s, prov=%s]: "
                            + "avg=%.2f us, p99=%.2f us, readAmp=%.2fx, hitRate=%.2f%%%s%n",
                    rr.getParams().getParam("slotSize"),
                    rr.getParams().getParam("readSize"),
                    rr.getParams().getParam("distribution"),
                    rr.getParams().getParam("cacheBytes"),
                    rr.getParams().getParam("ioMode"),
                    rr.getParams().getParam("pageCacheMode"),
                    rr.getParams().getParam("cryptoMode"),
                    rr.getParams().getParam("provider"),
                    avgUs, p99Us, trueReadAmp,
                    Double.isNaN(hitRate) ? 0.0 : hitRate * 100.0,
                    formatGcSummary(sec));
        }
    }

    @SuppressWarnings("rawtypes")
    private static String formatGcSummary(Map<String, Result> sec) {
        Result norm = sec.get("gc.alloc.rate.norm");
        Result rate = sec.get("gc.alloc.rate");
        if (norm == null && rate == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        if (norm != null) {
            sb.append(String.format(Locale.ROOT, ", allocNorm=%.1f B/op", norm.getScore()));
        }
        if (rate != null) {
            sb.append(String.format(Locale.ROOT, ", allocRate=%.1f MB/s", rate.getScore()));
        }
        return sb.toString();
    }

    private static String insertTag(String path, String tag) {
        int dot = path.lastIndexOf('.');
        if (dot > 0) {
            return path.substring(0, dot) + "-" + tag + path.substring(dot);
        }
        return path + "-" + tag + ".csv";
    }
}