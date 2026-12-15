package org.bench.sstable.encryption;

import org.bench.sstable.encryption.EncryptionFormat;

import java.nio.ByteBuffer;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Off-heap (direct ByteBuffer) LRU cache of authenticated, decrypted records.
 *
 * <p>Unlike a power-of-two ChunkCache that indexes positions using bit masks, this cache
 * maps logical offsets using integer division and modulo over {@code plaintextRecordSize}.
 * Only tag-verified plaintext may enter this cache.
 */
public final class RecordCache {

    private static final class CacheKey {
        final long fileId;
        final long recordIndex;

        CacheKey(long fileId, long recordIndex) {
            this.fileId = fileId;
            this.recordIndex = recordIndex;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof CacheKey other)) {
                return false;
            }
            return fileId == other.fileId && recordIndex == other.recordIndex;
        }

        @Override
        public int hashCode() {
            int h = Long.hashCode(fileId);
            h = 31 * h + Long.hashCode(recordIndex);
            return h;
        }
    }

    private static final class CacheEntry {
        final ByteBuffer directPlaintext;
        int validLen;

        CacheEntry(ByteBuffer directPlaintext, int validLen) {
            this.directPlaintext = directPlaintext;
            this.validLen = validLen;
        }
    }

    private final EncryptionFormat format;
    private final int maxEntries;
    private final ReentrantLock lock = new ReentrantLock();
    private final LinkedHashMap<CacheKey, CacheEntry> lruMap;

    private long hits;
    private long misses;
    private long evictions;

    public RecordCache(EncryptionFormat format, long maxBytes) {
        this.format = Objects.requireNonNull(format, "format");
        if (maxBytes < 0) {
            throw new IllegalArgumentException("maxBytes must be >= 0");
        }
        this.maxEntries = (int) Math.min(Integer.MAX_VALUE, maxBytes / format.plaintextRecordSize());
        this.lruMap = new LinkedHashMap<>(16, 0.75f, true);
    }

    public EncryptionFormat format() {
        return format;
    }

    public int maxEntries() {
        return maxEntries;
    }

    public long maxBytes() {
        return (long) maxEntries * format.plaintextRecordSize();
    }

    public int getByLogicalOffset(long fileId, long logicalOffset, int length, ByteBuffer dst) {
        long recordIndex = format.recordIndex(logicalOffset);
        int intraRecord = format.intraRecordOffset(logicalOffset);
        return get(fileId, recordIndex, intraRecord, length, dst);
    }

    public int get(long fileId, long recordIndex, int intraRecord, int length, ByteBuffer dst) {
        if (maxEntries == 0) {
            lock.lock();
            try {
                misses++;
            } finally {
                lock.unlock();
            }
            return -1;
        }
        CacheKey key = new CacheKey(fileId, recordIndex);
        lock.lock();
        try {
            CacheEntry entry = lruMap.get(key);
            if (entry == null) {
                misses++;
                return -1;
            }
            hits++;
            int available = entry.validLen - intraRecord;
            if (available <= 0) {
                return 0;
            }
            int toCopy = Math.min(length, available);
            ByteBuffer view = entry.directPlaintext.duplicate();
            view.position(intraRecord);
            view.limit(intraRecord + toCopy);
            dst.put(view);
            return toCopy;
        } finally {
            lock.unlock();
        }
    }

    public void putAuthenticated(long fileId, long recordIndex, ByteBuffer verifiedPlaintext, int validLen) {
        if (maxEntries == 0) {
            return;
        }
        if (validLen < 0 || validLen > format.plaintextRecordSize()) {
            throw new IllegalArgumentException("Invalid validLen: " + validLen);
        }
        if (verifiedPlaintext.remaining() < validLen) {
            throw new IllegalArgumentException("verifiedPlaintext remaining < validLen");
        }
        CacheKey key = new CacheKey(fileId, recordIndex);
        lock.lock();
        try {
            CacheEntry existing = lruMap.get(key);
            if (existing != null) {
                copyIntoSlot(verifiedPlaintext, validLen, existing);
                return;
            }

            ByteBuffer slotBuffer;
            if (lruMap.size() >= maxEntries) {
                Map.Entry<CacheKey, CacheEntry> eldest = lruMap.entrySet().iterator().next();
                lruMap.remove(eldest.getKey());
                evictions++;
                slotBuffer = eldest.getValue().directPlaintext;
            } else {
                slotBuffer = ByteBuffer.allocateDirect(format.plaintextRecordSize());
            }
            CacheEntry entry = new CacheEntry(slotBuffer, validLen);
            copyIntoSlot(verifiedPlaintext, validLen, entry);
            lruMap.put(key, entry);
        } finally {
            lock.unlock();
        }
    }

    private static void copyIntoSlot(ByteBuffer src, int validLen, CacheEntry entry) {
        ByteBuffer view = src.duplicate();
        view.limit(view.position() + validLen);
        entry.directPlaintext.clear();
        entry.directPlaintext.put(view);
        entry.directPlaintext.flip();
        entry.validLen = validLen;
    }

    public long hits() {
        lock.lock();
        try {
            return hits;
        } finally {
            lock.unlock();
        }
    }

    public long misses() {
        lock.lock();
        try {
            return misses;
        } finally {
            lock.unlock();
        }
    }

    public long evictions() {
        lock.lock();
        try {
            return evictions;
        } finally {
            lock.unlock();
        }
    }

    public int entryCount() {
        lock.lock();
        try {
            return lruMap.size();
        } finally {
            lock.unlock();
        }
    }

    public long usedBytes() {
        return (long) entryCount() * format.plaintextRecordSize();
    }

    public double hitRate() {
        lock.lock();
        try {
            long total = hits + misses;
            return total == 0 ? 0.0 : (double) hits / total;
        } finally {
            lock.unlock();
        }
    }

    public void resetCounters() {
        lock.lock();
        try {
            hits = 0;
            misses = 0;
            evictions = 0;
        } finally {
            lock.unlock();
        }
    }

    public void clear() {
        lock.lock();
        try {
            lruMap.clear();
            hits = 0;
            misses = 0;
            evictions = 0;
        } finally {
            lock.unlock();
        }
    }
}