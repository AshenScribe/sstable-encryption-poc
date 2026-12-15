package org.bench.sstable.encryption;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.lang.management.ManagementFactory;
import java.lang.management.ThreadMXBean;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.KeyStore;
import java.security.Provider;
import java.security.SecureRandom;
import java.util.Locale;
import java.util.SplittableRandom;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Standalone TLS 1.3 loopback streaming harness comparing:
 *   Mode A: Ciphertext copy (stream encrypted file unchanged + DEK/metadata).
 *   Mode B: Decrypt on sender, transfer logical plaintext, re-encrypt on receiver with fresh DEK & salt.
 */
public final class StreamingHarness {

    private static final byte MODE_CIPHERTEXT_COPY = 1;
    private static final byte MODE_DECRYPT_REENCRYPT = 2;
    private static final int IO_CHUNK_BYTES = 65536;

    private static final class TransferMetrics {
        long wallNanos;
        long senderCpuNanos;
        long receiverCpuNanos;
        long logicalBytes;
        long wireBytes;
    }

    public static void main(String[] args) throws Exception {
        long fileBytes = 1L << 30; // 1 GiB
        Path dir = Path.of("bench-data");
        int slotSize = 65536;
        int warmup = 1;
        int iterations = 3;
        boolean fsync = false;
        boolean useAccp = false;

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--file-bytes" -> fileBytes = Long.parseLong(args[++i]);
                case "--dir" -> dir = Path.of(args[++i]);
                case "--slot-size" -> slotSize = Integer.parseInt(args[++i]);
                case "--warmup" -> warmup = Integer.parseInt(args[++i]);
                case "--iterations" -> iterations = Integer.parseInt(args[++i]);
                case "--fsync" -> fsync = Boolean.parseBoolean(args[++i]);
                case "--accp" -> useAccp = Boolean.parseBoolean(args[++i]);
                default -> throw new IllegalArgumentException("Unknown argument: " + args[i]);
            }
        }

        Provider provider = null;
        if (useAccp) {
            if (!CryptoProviders.isAccpAvailable()) {
                throw new IllegalStateException("ACCP requested via --accp true, but ACCP is not available");
            }
            provider = CryptoProviders.getAccpProvider();
        }

        Files.createDirectories(dir);
        EnvironmentReport.print(dir);

        EncryptionFormat format = EncryptionFormat.forSlotSize(slotSize);
        Path sourceData = dir.resolve("streaming-src-" + slotSize + "-" + fileBytes + ".db");
        Path sourceMeta = FileMetadata.defaultMetaPath(sourceData);
        Path dekFile = dir.resolve("streaming-src-" + slotSize + "-" + fileBytes + ".dek");

        byte[] sourceDek = ensureSourceFile(sourceData, sourceMeta, dekFile, fileBytes, format, provider);

        Path tlsTempDir = Files.createTempDirectory("sstable-tls-");
        try {
            SSLContext sslContext = buildSelfSignedTls13Context(tlsTempDir);

            System.out.printf(Locale.ROOT,
                    "%nStreaming Harness Config: fileBytes=%d (%.2f MiB), format=%s, provider=%s, fsync=%s, warmup=%d, iters=%d%n",
                    fileBytes, fileBytes / (1024.0 * 1024.0), format,
                    provider == null ? "JDK-default" : provider.getName(),
                    fsync, warmup, iterations);

            for (int w = 0; w < warmup; w++) {
                runModeA(sslContext, sourceData, sourceMeta, sourceDek, dir, fsync);
                runModeB(sslContext, sourceData, sourceMeta, sourceDek, dir, format, provider, fsync);
            }

            System.out.println("\nMode,Iter,LogicalMB/s,WireMB/s,WallSec,SenderCpuSec,ReceiverCpuSec,TotalCpuSec");
            for (int it = 1; it <= iterations; it++) {
                TransferMetrics mA = runModeA(sslContext, sourceData, sourceMeta, sourceDek, dir, fsync);
                printMetrics("A_CIPHERTEXT_COPY", it, mA);

                TransferMetrics mB = runModeB(sslContext, sourceData, sourceMeta, sourceDek, dir, format, provider, fsync);
                printMetrics("B_DECRYPT_REENCRYPT", it, mB);
            }
        } finally {
            deleteQuietly(tlsTempDir.resolve("keystore.p12"));
            deleteQuietly(tlsTempDir);
        }
    }

    private static void printMetrics(String mode, int iter, TransferMetrics m) {
        double wallSec = m.wallNanos / 1e9;
        double logicalMbPerSec = (m.logicalBytes / 1_000_000.0) / wallSec;
        double wireMbPerSec = (m.wireBytes / 1_000_000.0) / wallSec;
        double senderCpuSec = m.senderCpuNanos >= 0 ? m.senderCpuNanos / 1e9 : Double.NaN;
        double receiverCpuSec = m.receiverCpuNanos >= 0 ? m.receiverCpuNanos / 1e9 : Double.NaN;
        double totalCpuSec = (m.senderCpuNanos >= 0 && m.receiverCpuNanos >= 0)
                ? (m.senderCpuNanos + m.receiverCpuNanos) / 1e9
                : Double.NaN;
        System.out.printf(Locale.ROOT,
                "%s,%d,%.2f,%.2f,%.3f,%.3f,%.3f,%.3f%n",
                mode, iter, logicalMbPerSec, wireMbPerSec, wallSec, senderCpuSec, receiverCpuSec, totalCpuSec);
    }

    private static byte[] ensureSourceFile(
            Path dataFile,
            Path metaFile,
            Path dekFile,
            long fileBytes,
            EncryptionFormat format,
            Provider provider) throws IOException {
        if (Files.exists(dataFile) && Files.exists(metaFile) && Files.exists(dekFile)) {
            byte[] dek = Files.readAllBytes(dekFile);
            if (dek.length == EncryptionFormat.DEK_BYTES) {
                FileMetadata meta = FileMetadata.readAndVerify(metaFile, dek);
                if (meta.logicalLength() == fileBytes
                        && meta.format().physicalSlotSize() == format.physicalSlotSize()
                        && Files.size(dataFile) == meta.physicalLength()) {
                    System.out.println("Reusing existing encrypted file: " + dataFile);
                    return dek;
                }
            }
        }

        System.out.println("Generating encrypted source file (" + fileBytes + " bytes): " + dataFile);
        SecureRandom sr = new SecureRandom();
        byte[] dek = new byte[EncryptionFormat.DEK_BYTES];
        byte[] sstableId = new byte[EncryptionFormat.SSTABLE_ID_BYTES];
        byte[] salt = new byte[EncryptionFormat.SALT_BYTES];
        sr.nextBytes(dek);
        sr.nextBytes(sstableId);
        sr.nextBytes(salt);

        SplittableRandom rng = new SplittableRandom(12345L);
        byte[] chunk = new byte[1 << 20];
        try (EncryptedFileWriter writer = new EncryptedFileWriter(
                dataFile, metaFile, dek, sstableId, "Data.db", salt,
                EncryptionFormat.DEFAULT_CIPHER_SUITE_ID, format, provider)) {
            long remaining = fileBytes;
            while (remaining > 0) {
                rng.nextBytes(chunk);
                int toWrite = (int) Math.min(chunk.length, remaining);
                writer.write(chunk, 0, toWrite);
                remaining -= toWrite;
            }
            writer.finish(false);
        }
        Files.write(dekFile, dek);
        return dek;
    }

    private static TransferMetrics runModeA(
            SSLContext sslContext,
            Path sourceData,
            Path sourceMeta,
            byte[] sourceDek,
            Path workDir,
            boolean fsync) throws Exception {
        Path destData = workDir.resolve("streaming-dst-modeA.db");
        Path destMeta = FileMetadata.defaultMetaPath(destData);
        deleteQuietly(destData);
        deleteQuietly(destMeta);

        FileMetadata srcMetadata = FileMetadata.readAndVerify(sourceMeta, sourceDek);
        TransferMetrics metrics = new TransferMetrics();
        metrics.logicalBytes = srcMetadata.logicalLength();

        ThreadMXBean threadBean = initCpuBean();
        AtomicReference<Throwable> error = new AtomicReference<>();

        SSLServerSocketFactory ssf = sslContext.getServerSocketFactory();
        try (SSLServerSocket serverSocket = (SSLServerSocket) ssf.createServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            serverSocket.setEnabledProtocols(new String[]{"TLSv1.3"});
            serverSocket.setNeedClientAuth(true);
            int port = serverSocket.getLocalPort();

            Thread receiverThread = new Thread(() -> {
                long cpuStart = currentCpu(threadBean);
                try (SSLSocket socket = (SSLSocket) serverSocket.accept()) {
                    socket.setEnabledProtocols(new String[]{"TLSv1.3"});
                    socket.setTcpNoDelay(true);
                    DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream(), IO_CHUNK_BYTES));
                    DataOutputStream out = new DataOutputStream(socket.getOutputStream());

                    byte mode = in.readByte();
                    if (mode != MODE_CIPHERTEXT_COPY) {
                        throw new IOException("Unexpected mode: " + mode);
                    }
                    byte[] sstableId = in.readNBytes(EncryptionFormat.SSTABLE_ID_BYTES);
                    int compLen = in.readUnsignedShort();
                    String componentId = new String(in.readNBytes(compLen), StandardCharsets.UTF_8);
                    byte[] salt = in.readNBytes(EncryptionFormat.SALT_BYTES);
                    byte suite = in.readByte();
                    int ptSize = in.readInt();
                    int slotSize = in.readInt();
                    long logicalLen = in.readLong();
                    long physicalLen = in.readLong();
                    byte[] dek = in.readNBytes(EncryptionFormat.DEK_BYTES);

                    EncryptionFormat fmt = new EncryptionFormat(ptSize, slotSize);
                    FileMetadata recvMeta = new FileMetadata(
                            sstableId, componentId, salt, suite, fmt, logicalLen, physicalLen);

                    byte[] buf = new byte[IO_CHUNK_BYTES];
                    ByteBuffer bb = ByteBuffer.wrap(buf);
                    try (FileChannel ch = FileChannel.open(
                            destData, StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                        long remaining = physicalLen;
                        while (remaining > 0) {
                            int want = (int) Math.min(buf.length, remaining);
                            int n = in.read(buf, 0, want);
                            if (n < 0) {
                                throw new EOFException("Stream truncated");
                            }
                            bb.position(0).limit(n);
                            while (bb.hasRemaining()) {
                                ch.write(bb);
                            }
                            remaining -= n;
                        }
                        if (fsync) {
                            ch.force(true);
                        }
                    }
                    recvMeta.writeTo(destMeta, dek);
                    out.writeByte(1);
                    out.flush();
                } catch (Throwable t) {
                    error.compareAndSet(null, t);
                } finally {
                    long cpuEnd = currentCpu(threadBean);
                    metrics.receiverCpuNanos = (cpuStart >= 0 && cpuEnd >= 0) ? (cpuEnd - cpuStart) : -1L;
                }
            }, "modeA-receiver");

            Thread senderThread = new Thread(() -> {
                long cpuStart = currentCpu(threadBean);
                SSLSocketFactory sf = sslContext.getSocketFactory();
                try (SSLSocket socket = (SSLSocket) sf.createSocket(InetAddress.getLoopbackAddress(), port)) {
                    socket.setEnabledProtocols(new String[]{"TLSv1.3"});
                    socket.setTcpNoDelay(true);
                    DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream(), IO_CHUNK_BYTES));
                    DataInputStream in = new DataInputStream(socket.getInputStream());

                    byte[] compBytes = srcMetadata.componentId().getBytes(StandardCharsets.UTF_8);
                    out.writeByte(MODE_CIPHERTEXT_COPY);
                    out.write(srcMetadata.sstableId());
                    out.writeShort(compBytes.length);
                    out.write(compBytes);
                    out.write(srcMetadata.componentSalt());
                    out.writeByte(srcMetadata.cipherSuiteId());
                    out.writeInt(srcMetadata.format().plaintextRecordSize());
                    out.writeInt(srcMetadata.format().physicalSlotSize());
                    out.writeLong(srcMetadata.logicalLength());
                    out.writeLong(srcMetadata.physicalLength());
                    out.write(sourceDek);

                    byte[] buf = new byte[IO_CHUNK_BYTES];
                    ByteBuffer bb = ByteBuffer.wrap(buf);
                    long sentPayload = 0L;
                    try (FileChannel ch = FileChannel.open(sourceData, StandardOpenOption.READ)) {
                        while (true) {
                            bb.clear();
                            int n = ch.read(bb);
                            if (n < 0) {
                                break;
                            }
                            out.write(buf, 0, n);
                            sentPayload += n;
                        }
                    }
                    out.flush();
                    metrics.wireBytes = sentPayload;
                    byte ack = in.readByte();
                    if (ack != 1) {
                        throw new IOException("Invalid ACK: " + ack);
                    }
                } catch (Throwable t) {
                    error.compareAndSet(null, t);
                } finally {
                    long cpuEnd = currentCpu(threadBean);
                    metrics.senderCpuNanos = (cpuStart >= 0 && cpuEnd >= 0) ? (cpuEnd - cpuStart) : -1L;
                }
            }, "modeA-sender");

            long wallStart = System.nanoTime();
            receiverThread.start();
            senderThread.start();
            senderThread.join();
            receiverThread.join();
            metrics.wallNanos = System.nanoTime() - wallStart;

            if (error.get() != null) {
                throw new RuntimeException("Mode A failed", error.get());
            }
        } finally {
            deleteQuietly(destData);
            deleteQuietly(destMeta);
        }
        return metrics;
    }

    private static TransferMetrics runModeB(
            SSLContext sslContext,
            Path sourceData,
            Path sourceMeta,
            byte[] sourceDek,
            Path workDir,
            EncryptionFormat format,
            Provider provider,
            boolean fsync) throws Exception {
        Path destData = workDir.resolve("streaming-dst-modeB.db");
        Path destMeta = FileMetadata.defaultMetaPath(destData);
        deleteQuietly(destData);
        deleteQuietly(destMeta);

        TransferMetrics metrics = new TransferMetrics();
        ThreadMXBean threadBean = initCpuBean();
        AtomicReference<Throwable> error = new AtomicReference<>();

        SSLServerSocketFactory ssf = sslContext.getServerSocketFactory();
        try (SSLServerSocket serverSocket = (SSLServerSocket) ssf.createServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            serverSocket.setEnabledProtocols(new String[]{"TLSv1.3"});
            serverSocket.setNeedClientAuth(true);
            int port = serverSocket.getLocalPort();

            Thread receiverThread = new Thread(() -> {
                long cpuStart = currentCpu(threadBean);
                SecureRandom sr = new SecureRandom();
                try (SSLSocket socket = (SSLSocket) serverSocket.accept()) {
                    socket.setEnabledProtocols(new String[]{"TLSv1.3"});
                    socket.setTcpNoDelay(true);
                    DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream(), IO_CHUNK_BYTES));
                    DataOutputStream out = new DataOutputStream(socket.getOutputStream());

                    byte mode = in.readByte();
                    if (mode != MODE_DECRYPT_REENCRYPT) {
                        throw new IOException("Unexpected mode: " + mode);
                    }
                    int compLen = in.readUnsignedShort();
                    String componentId = new String(in.readNBytes(compLen), StandardCharsets.UTF_8);
                    long logicalLen = in.readLong();

                    byte[] freshDek = new byte[EncryptionFormat.DEK_BYTES];
                    byte[] freshSstableId = new byte[EncryptionFormat.SSTABLE_ID_BYTES];
                    byte[] freshSalt = new byte[EncryptionFormat.SALT_BYTES];
                    sr.nextBytes(freshDek);
                    sr.nextBytes(freshSstableId);
                    sr.nextBytes(freshSalt);

                    byte[] buf = new byte[format.plaintextRecordSize()];
                    try (EncryptedFileWriter writer = new EncryptedFileWriter(
                            destData, destMeta, freshDek, freshSstableId, componentId, freshSalt,
                            EncryptionFormat.DEFAULT_CIPHER_SUITE_ID, format, provider)) {
                        long remaining = logicalLen;
                        while (remaining > 0) {
                            int want = (int) Math.min(buf.length, remaining);
                            int n = in.read(buf, 0, want);
                            if (n < 0) {
                                throw new EOFException("Plaintext stream truncated");
                            }
                            writer.write(buf, 0, n);
                            remaining -= n;
                        }
                        writer.finish(fsync);
                    }
                    out.writeByte(1);
                    out.flush();
                } catch (Throwable t) {
                    error.compareAndSet(null, t);
                } finally {
                    long cpuEnd = currentCpu(threadBean);
                    metrics.receiverCpuNanos = (cpuStart >= 0 && cpuEnd >= 0) ? (cpuEnd - cpuStart) : -1L;
                }
            }, "modeB-receiver");

            Thread senderThread = new Thread(() -> {
                long cpuStart = currentCpu(threadBean);
                SSLSocketFactory sf = sslContext.getSocketFactory();
                try (SSLSocket socket = (SSLSocket) sf.createSocket(InetAddress.getLoopbackAddress(), port);
                     EncryptedFileReader reader = EncryptedFileReader.open(
                             sourceData, sourceMeta, sourceDek, null, provider,
                             EncryptedFileReader.IoMode.BUFFERED, EncryptedFileReader.CryptoMode.HEAP_STAGED)) {
                    socket.setEnabledProtocols(new String[]{"TLSv1.3"});
                    socket.setTcpNoDelay(true);
                    DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream(), IO_CHUNK_BYTES));
                    DataInputStream in = new DataInputStream(socket.getInputStream());

                    FileMetadata srcMeta = reader.metadata();
                    long logicalLen = srcMeta.logicalLength();
                    metrics.logicalBytes = logicalLen;
                    metrics.wireBytes = logicalLen;

                    byte[] compBytes = srcMeta.componentId().getBytes(StandardCharsets.UTF_8);
                    out.writeByte(MODE_DECRYPT_REENCRYPT);
                    out.writeShort(compBytes.length);
                    out.write(compBytes);
                    out.writeLong(logicalLen);

                    byte[] buf = new byte[format.plaintextRecordSize()];
                    ByteBuffer bb = ByteBuffer.wrap(buf);
                    long offset = 0L;
                    while (offset < logicalLen) {
                        bb.clear();
                        int n = reader.read(offset, bb);
                        if (n <= 0) {
                            break;
                        }
                        out.write(buf, 0, n);
                        offset += n;
                    }
                    out.flush();
                    byte ack = in.readByte();
                    if (ack != 1) {
                        throw new IOException("Invalid ACK: " + ack);
                    }
                } catch (Throwable t) {
                    error.compareAndSet(null, t);
                } finally {
                    long cpuEnd = currentCpu(threadBean);
                    metrics.senderCpuNanos = (cpuStart >= 0 && cpuEnd >= 0) ? (cpuEnd - cpuStart) : -1L;
                }
            }, "modeB-sender");

            long wallStart = System.nanoTime();
            receiverThread.start();
            senderThread.start();
            senderThread.join();
            receiverThread.join();
            metrics.wallNanos = System.nanoTime() - wallStart;

            if (error.get() != null) {
                throw new RuntimeException("Mode B failed", error.get());
            }
        } finally {
            deleteQuietly(destData);
            deleteQuietly(destMeta);
        }
        return metrics;
    }

    private static SSLContext buildSelfSignedTls13Context(Path tempDir) throws Exception {
        Path keystorePath = tempDir.resolve("keystore.p12");
        deleteQuietly(keystorePath);
        String password = "changeit";
        boolean isWin = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
        String keytool = Path.of(System.getProperty("java.home"), "bin", isWin ? "keytool.exe" : "keytool").toString();

        ProcessBuilder pb = new ProcessBuilder(
                keytool,
                "-genkeypair",
                "-alias", "loopback",
                "-keyalg", "EC",
                "-keysize", "256",
                "-sigalg", "SHA256withECDSA",
                "-validity", "1",
                "-storetype", "PKCS12",
                "-keystore", keystorePath.toString(),
                "-storepass", password,
                "-keypass", password,
                "-dname", "CN=localhost",
                "-ext", "SAN=DNS:localhost,IP:127.0.0.1",
                "-noprompt"
        ).redirectErrorStream(true);

        Process p = pb.start();
        String output;
        try (InputStream is = p.getInputStream()) {
            output = new String(is.readAllBytes(), StandardCharsets.UTF_8);
        }
        int exit = p.waitFor();
        if (exit != 0) {
            throw new IllegalStateException("keytool failed (exit=" + exit + "): " + output);
        }

        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream is = Files.newInputStream(keystorePath)) {
            ks.load(is, password.toCharArray());
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, password.toCharArray());

        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ks);

        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), new SecureRandom());
        return ctx;
    }

    private static ThreadMXBean initCpuBean() {
        ThreadMXBean bean = ManagementFactory.getThreadMXBean();
        if (bean.isThreadCpuTimeSupported() && !bean.isThreadCpuTimeEnabled()) {
            bean.setThreadCpuTimeEnabled(true);
        }
        return bean;
    }

    private static long currentCpu(ThreadMXBean bean) {
        return bean.isThreadCpuTimeSupported() ? bean.getCurrentThreadCpuTime() : -1L;
    }

    private static void deleteQuietly(Path p) {
        try {
            Files.deleteIfExists(p);
        } catch (IOException ignored) {
        }
    }
}