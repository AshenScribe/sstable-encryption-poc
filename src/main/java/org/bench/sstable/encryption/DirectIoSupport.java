package org.bench.sstable.encryption;

import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.FileStore;
import java.nio.file.Files;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/**
 * Helpers for Linux O_DIRECT FileChannel access via {@code com.sun.nio.file.ExtendedOpenOption.DIRECT}
 * and block-aligned off-heap ByteBuffers using {@link ByteBuffer#alignedSlice(int)}.
 */
public final class DirectIoSupport {

    private static final int DEFAULT_BLOCK_SIZE = 4096;
    private static final OpenOption DIRECT_OPEN_OPTION = resolveDirectOpenOption();

    private DirectIoSupport() {
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static OpenOption resolveDirectOpenOption() {
        try {
            Class<?> clazz = Class.forName("com.sun.nio.file.ExtendedOpenOption");
            return (OpenOption) Enum.valueOf((Class<Enum>) clazz, "DIRECT");
        } catch (Throwable ignored) {
            return null;
        }
    }

    public static boolean isDirectOptionAvailable() {
        return DIRECT_OPEN_OPTION != null;
    }

    public static int blockSizeFor(Path path) {
        try {
            Path target = path;
            while (target != null && !Files.exists(target)) {
                target = target.getParent();
            }
            if (target != null) {
                FileStore store = Files.getFileStore(target);
                long bs = store.getBlockSize();
                if (bs > 0 && bs <= Integer.MAX_VALUE && Long.bitCount(bs) == 1) {
                    return (int) bs;
                }
            }
        } catch (IOException ignored) {
        }
        return DEFAULT_BLOCK_SIZE;
    }

    public static ByteBuffer allocateAlignedDirect(int size, int alignment) {
        if (size <= 0) {
            throw new IllegalArgumentException("size must be > 0");
        }
        if (alignment <= 0 || Integer.bitCount(alignment) != 1) {
            throw new IllegalArgumentException("alignment must be a power of 2: " + alignment);
        }
        ByteBuffer raw = ByteBuffer.allocateDirect(size + alignment);
        ByteBuffer aligned = raw.alignedSlice(alignment);
        if (aligned.capacity() < size) {
            throw new IllegalStateException("Aligned slice too small: " + aligned.capacity() + " < " + size);
        }
        aligned.limit(size);
        return aligned.slice();
    }

    public static FileChannel openReadChannel(Path file, boolean directIo, EncryptionFormat format) throws IOException {
        if (!directIo) {
            return FileChannel.open(file, StandardOpenOption.READ);
        }
        if (DIRECT_OPEN_OPTION == null) {
            throw new UnsupportedOperationException(
                    "ExtendedOpenOption.DIRECT is not available on this JVM/platform");
        }
        int blockSize = blockSizeFor(file);
        if (format.physicalSlotSize() % blockSize != 0) {
            throw new IOException("Slot size " + format.physicalSlotSize()
                    + " is not a multiple of filesystem block size " + blockSize);
        }
        FileChannel ch = FileChannel.open(file, StandardOpenOption.READ, DIRECT_OPEN_OPTION);
        try {
            if (ch.size() >= blockSize) {
                ByteBuffer probe = allocateAlignedDirect(blockSize, blockSize);
                while (probe.hasRemaining()) {
                    if (ch.read(probe, 0L) < 0) {
                        break;
                    }
                }
            }
            return ch;
        } catch (IOException | RuntimeException e) {
            ch.close();
            throw new IOException("O_DIRECT read unsupported on " + file + ": " + e.getMessage(), e);
        }
    }

    public static boolean probeDirectIoSupported(Path existingFile, EncryptionFormat format) {
        try (FileChannel ch = openReadChannel(existingFile, true, format)) {
            return ch.isOpen();
        } catch (Throwable ignored) {
            return false;
        }
    }

    public static boolean isAligned(ByteBuffer buf, int alignment) {
        try {
            Method m = ByteBuffer.class.getMethod("alignmentOffset", int.class, int.class);
            int off = (int) m.invoke(buf, 0, alignment);
            return off == 0;
        } catch (Throwable ignored) {
            return buf.alignmentOffset(0, alignment) == 0;
        }
    }
}