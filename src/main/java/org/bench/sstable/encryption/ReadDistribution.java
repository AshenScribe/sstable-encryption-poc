package org.bench.sstable.encryption;

import java.util.SplittableRandom;

/**
 * Workload generators for read offset patterns and mixed read sizes.
 */
public final class ReadDistribution {

    public enum Pattern {
        UNIFORM,
        HOTSET_80_20,
        ZIPFIAN,
        SEQUENTIAL;

        public static Pattern parse(String raw) {
            if ("HOTSET".equalsIgnoreCase(raw)) {
                return HOTSET_80_20;
            }
            return Pattern.valueOf(raw.toUpperCase());
        }
    }

    /**
     * Weighted realistic SSTable logical read sizes when {@code readSize = MIXED}:
     * 50% 100 B (index/point probes), 25% 1 KiB, 15% 4 KiB, 7% 16 KiB, 3% 64 KiB.
     */
    public static final int MAX_MIXED_READ_SIZE = 65536;
    public static final int DEFAULT_ZIPF_UNIT_BYTES = 16384;

    private final Pattern pattern;
    private final long fileBytes;
    private final int zipfUnitBytes;
    private final long zipfUnitCount;

    private final double zipfTheta = 0.99;
    private final double zipfAlpha;
    private final double zipfZeta2;
    private final double zipfZetaN;
    private final double zipfEta;

    private long seqCursor;

    public ReadDistribution(Pattern pattern, long fileBytes, int zipfUnitBytes, long initialSeqOffset) {
        if (fileBytes <= 0) {
            throw new IllegalArgumentException("fileBytes must be > 0");
        }
        if (zipfUnitBytes <= 0) {
            throw new IllegalArgumentException("zipfUnitBytes must be > 0");
        }
        this.pattern = pattern;
        this.fileBytes = fileBytes;
        this.zipfUnitBytes = zipfUnitBytes;
        this.zipfUnitCount = Math.max(1L, (fileBytes + zipfUnitBytes - 1L) / zipfUnitBytes);
        this.seqCursor = Math.floorMod(initialSeqOffset, fileBytes);

        if (pattern == Pattern.ZIPFIAN && zipfUnitCount > 1) {
            this.zipfAlpha = 1.0 / (1.0 - zipfTheta);
            this.zipfZeta2 = 1.0 + Math.pow(0.5, zipfTheta);
            this.zipfZetaN = computeZeta(zipfUnitCount, zipfTheta);
            this.zipfEta = (1.0 - Math.pow(2.0 / zipfUnitCount, 1.0 - zipfTheta))
                    / (1.0 - zipfZeta2 / zipfZetaN);
        } else {
            this.zipfAlpha = 0.0;
            this.zipfZeta2 = 0.0;
            this.zipfZetaN = 1.0;
            this.zipfEta = 0.0;
        }
    }

    public static int sampleMixedReadSize(SplittableRandom rng) {
        int r = rng.nextInt(100);
        if (r < 50) {
            return 100;
        } else if (r < 75) {
            return 1024;
        } else if (r < 90) {
            return 4096;
        } else if (r < 97) {
            return 16384;
        } else {
            return 65536;
        }
    }

    public long nextOffset(SplittableRandom rng, int readSize) {
        if (readSize <= 0 || readSize > fileBytes) {
            throw new IllegalArgumentException("readSize out of range: " + readSize);
        }
        long maxStart = fileBytes - readSize;
        if (maxStart == 0L) {
            return 0L;
        }
        return switch (pattern) {
            case UNIFORM -> rng.nextLong(maxStart + 1L);
            case HOTSET_80_20 -> sampleHotset8020(rng, maxStart);
            case ZIPFIAN -> sampleZipfian(rng, maxStart);
            case SEQUENTIAL -> nextSequential(readSize, maxStart);
        };
    }

    private long sampleHotset8020(SplittableRandom rng, long maxStart) {
        long hotSpan = Math.max(1L, Math.min(maxStart + 1L, fileBytes / 5L));
        if (rng.nextInt(100) < 80 || hotSpan > maxStart) {
            return rng.nextLong(hotSpan);
        }
        return hotSpan + rng.nextLong((maxStart + 1L) - hotSpan);
    }

    private long sampleZipfian(SplittableRandom rng, long maxStart) {
        long maxUnit = maxStart / zipfUnitBytes;
        long effectiveUnits = Math.min(zipfUnitCount, maxUnit + 1L);
        if (effectiveUnits <= 1L) {
            return rng.nextLong(maxStart + 1L);
        }

        double u = rng.nextDouble();
        double uz = u * zipfZetaN;
        long rank;
        if (uz < 1.0) {
            rank = 0L;
        } else if (uz < zipfZeta2) {
            rank = 1L;
        } else {
            rank = (long) (effectiveUnits * Math.pow(zipfEta * u - zipfEta + 1.0, zipfAlpha));
            if (rank < 0L) {
                rank = 0L;
            } else if (rank >= effectiveUnits) {
                rank = effectiveUnits - 1L;
            }
        }

        long unit = Math.floorMod(mix64(rank), effectiveUnits);
        long unitStart = unit * (long) zipfUnitBytes;
        long maxIntra = Math.min(zipfUnitBytes, (maxStart - unitStart) + 1L);
        int intra = maxIntra > 1 ? rng.nextInt((int) maxIntra) : 0;
        return unitStart + intra;
    }

    private long nextSequential(int readSize, long maxStart) {
        long pos = seqCursor;
        if (pos > maxStart) {
            pos = 0L;
        }
        long next = pos + readSize;
        seqCursor = next > maxStart ? 0L : next;
        return pos;
    }

    private static double computeZeta(long n, double theta) {
        double sum = 0.0;
        for (long i = 1; i <= n; i++) {
            sum += 1.0 / Math.pow(i, theta);
        }
        return sum;
    }

    private static long mix64(long z) {
        z = (z ^ (z >>> 30)) * 0xbf58476d1ce4e5b9L;
        z = (z ^ (z >>> 27)) * 0x94d049bb133111ebL;
        return z ^ (z >>> 31);
    }
}