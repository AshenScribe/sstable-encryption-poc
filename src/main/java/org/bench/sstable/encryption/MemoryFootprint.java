package org.bench.sstable.encryption;

import org.bench.sstable.encryption.RecordCache;

import java.io.IOException;
import java.lang.management.BufferPoolMXBean;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;

/**
 * Captures combined process heap, off-heap direct buffers, RecordCache occupancy,
 * process RSS, and Linux OS page cache metrics.
 */
public final class MemoryFootprint {

    public static final class Snapshot {
        public final long jvmHeapUsedBytes;
        public final long jvmHeapCommittedBytes;
        public final long directBufferUsedBytes;
        public final long directBufferCount;
        public final long recordCacheUsedBytes;
        public final long recordCacheMaxBytes;
        public final long processVmRssBytes;
        public final long osPageCacheBytes;

        Snapshot(
                long jvmHeapUsedBytes,
                long jvmHeapCommittedBytes,
                long directBufferUsedBytes,
                long directBufferCount,
                long recordCacheUsedBytes,
                long recordCacheMaxBytes,
                long processVmRssBytes,
                long osPageCacheBytes) {
            this.jvmHeapUsedBytes = jvmHeapUsedBytes;
            this.jvmHeapCommittedBytes = jvmHeapCommittedBytes;
            this.directBufferUsedBytes = directBufferUsedBytes;
            this.directBufferCount = directBufferCount;
            this.recordCacheUsedBytes = recordCacheUsedBytes;
            this.recordCacheMaxBytes = recordCacheMaxBytes;
            this.processVmRssBytes = processVmRssBytes;
            this.osPageCacheBytes = osPageCacheBytes;
        }

        public String formatLine(String label, Snapshot baseline) {
            long pageCacheDelta = (osPageCacheBytes >= 0 && baseline != null && baseline.osPageCacheBytes >= 0)
                    ? (osPageCacheBytes - baseline.osPageCacheBytes)
                    : -1L;
            return String.format(Locale.ROOT,
                    "[Memory %s] heapUsed=%.1f MiB, directBuffers=%.1f MiB (count=%d), "
                            + "recordCache=%.1f/%.1f MiB, vmRSS=%s, osPageCache=%s%s",
                    label,
                    toMiB(jvmHeapUsedBytes),
                    toMiB(directBufferUsedBytes),
                    directBufferCount,
                    toMiB(recordCacheUsedBytes),
                    toMiB(recordCacheMaxBytes),
                    processVmRssBytes >= 0 ? String.format(Locale.ROOT, "%.1f MiB", toMiB(processVmRssBytes)) : "n/a",
                    osPageCacheBytes >= 0 ? String.format(Locale.ROOT, "%.1f MiB", toMiB(osPageCacheBytes)) : "n/a",
                    pageCacheDelta != -1L
                            ? String.format(Locale.ROOT, " (delta=%+.1f MiB)", toMiB(pageCacheDelta))
                            : "");
        }
    }

    private MemoryFootprint() {
    }

    public static Snapshot capture(RecordCache cache) {
        var memBean = ManagementFactory.getMemoryMXBean();
        var heap = memBean.getHeapMemoryUsage();

        long directBytes = 0L;
        long directCount = 0L;
        List<BufferPoolMXBean> pools = ManagementFactory.getPlatformMXBeans(BufferPoolMXBean.class);
        for (BufferPoolMXBean pool : pools) {
            if ("direct".equalsIgnoreCase(pool.getName())) {
                directBytes += pool.getMemoryUsed();
                directCount += pool.getCount();
            }
        }

        long cacheUsed = cache != null ? cache.usedBytes() : 0L;
        long cacheMax = cache != null ? cache.maxBytes() : 0L;
        long vmRss = readProcSelfVmRssBytes();
        long osPageCache = readLinuxPageCacheBytes();

        return new Snapshot(
                heap.getUsed(),
                heap.getCommitted(),
                directBytes,
                directCount,
                cacheUsed,
                cacheMax,
                vmRss,
                osPageCache);
    }

    private static long readProcSelfVmRssBytes() {
        Path status = Path.of("/proc/self/status");
        if (!Files.isReadable(status)) {
            return -1L;
        }
        try {
            for (String line : Files.readAllLines(status, StandardCharsets.UTF_8)) {
                if (line.startsWith("VmRSS:")) {
                    return parseProcKbValue(line);
                }
            }
        } catch (IOException ignored) {
        }
        return -1L;
    }

    private static long readLinuxPageCacheBytes() {
        Path meminfo = Path.of("/proc/meminfo");
        if (!Files.isReadable(meminfo)) {
            return -1L;
        }
        long buffers = 0L;
        long cached = 0L;
        boolean found = false;
        try {
            for (String line : Files.readAllLines(meminfo, StandardCharsets.UTF_8)) {
                if (line.startsWith("Buffers:")) {
                    buffers = parseProcKbValue(line);
                    found = true;
                } else if (line.startsWith("Cached:")) {
                    cached = parseProcKbValue(line);
                    found = true;
                }
            }
        } catch (IOException ignored) {
            return -1L;
        }
        return found ? (buffers + cached) : -1L;
    }

    private static long parseProcKbValue(String line) {
        String[] parts = line.trim().split("\\s+");
        if (parts.length >= 2) {
            return Long.parseLong(parts[1]) * 1024L;
        }
        return -1L;
    }

    private static double toMiB(long bytes) {
        return bytes / (1024.0 * 1024.0);
    }
}