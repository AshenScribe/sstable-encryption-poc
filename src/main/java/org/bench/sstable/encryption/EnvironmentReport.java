package org.bench.sstable.encryption;

import org.bench.sstable.encryption.CryptoProviders;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileStore;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Prints host hardware, crypto flags, JVM, OS, filesystem, and NVMe status.
 */
public final class EnvironmentReport {

    private static final Set<String> CRYPTO_FLAGS = Set.of(
            "aes", "pclmulqdq", "avx", "avx2", "avx512f", "vaes", "vpclmulqdq", "sha_ni",
            "pmull", "sha1", "sha2", "sha512", "asimd"
    );

    private EnvironmentReport() {
    }

    public static void main(String[] args) {
        Path target = args.length > 0 ? Path.of(args[0]) : Path.of(".");
        print(target);
    }

    public static void print(Path targetPath) {
        Path absPath = targetPath.toAbsolutePath().normalize();
        System.out.println("=== Environment Report ===");
        System.out.println("JDK Version   : " + System.getProperty("java.version")
                + " (" + System.getProperty("java.vendor") + ")");
        System.out.println("JVM           : " + System.getProperty("java.vm.name")
                + " " + System.getProperty("java.vm.version"));
        System.out.println("OS            : " + System.getProperty("os.name")
                + " " + System.getProperty("os.version")
                + " (" + System.getProperty("os.arch") + ")");
        System.out.println("Cores (avail) : " + Runtime.getRuntime().availableProcessors());
        System.out.println("Max Heap (MiB): " + (Runtime.getRuntime().maxMemory() / (1024 * 1024)));
        System.out.println("ACCP Present  : " + CryptoProviders.isAccpAvailable());

        printCpuInfo();
        printStorageInfo(absPath);
        System.out.println("==========================");
    }

    private static void printCpuInfo() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("linux")) {
            Path cpuInfo = Path.of("/proc/cpuinfo");
            if (Files.isReadable(cpuInfo)) {
                String model = null;
                Set<String> matchedFlags = new LinkedHashSet<>();
                try {
                    for (String line : Files.readAllLines(cpuInfo, StandardCharsets.UTF_8)) {
                        int colon = line.indexOf(':');
                        if (colon < 0) {
                            continue;
                        }
                        String key = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
                        String val = line.substring(colon + 1).trim();
                        if (model == null && (key.equals("model name") || key.equals("hardware"))) {
                            model = val;
                        } else if ((key.equals("flags") || key.equals("features")) && matchedFlags.isEmpty()) {
                            for (String flag : val.split("\\s+")) {
                                String lf = flag.toLowerCase(Locale.ROOT);
                                if (CRYPTO_FLAGS.contains(lf)) {
                                    matchedFlags.add(lf);
                                }
                            }
                        }
                    }
                } catch (IOException ignored) {
                }
                System.out.println("CPU Model     : " + (model != null ? model : "unknown"));
                System.out.println("Crypto Flags  : " + (matchedFlags.isEmpty() ? "none/unreadable" : String.join(" ", matchedFlags)));
                return;
            }
        } else if (os.contains("mac")) {
            String brand = runCommand("sysctl", "-n", "machdep.cpu.brand_string");
            String features = runCommand("sysctl", "-n", "machdep.cpu.features");
            String leaf7 = runCommand("sysctl", "-n", "machdep.cpu.leaf7_features");
            String armAes = runCommand("sysctl", "-n", "hw.optional.arm.FEAT_AES");
            System.out.println("CPU Model     : " + (brand != null ? brand : "unknown"));
            List<String> flags = new ArrayList<>();
            for (String s : Arrays.asList(features, leaf7)) {
                if (s != null) {
                    for (String f : s.split("\\s+")) {
                        String lf = f.toLowerCase(Locale.ROOT);
                        if (CRYPTO_FLAGS.contains(lf) || lf.contains("aes") || lf.contains("avx")) {
                            flags.add(f);
                        }
                    }
                }
            }
            if ("1".equals(armAes)) {
                flags.add("FEAT_AES");
            }
            System.out.println("Crypto Flags  : " + (flags.isEmpty() ? "unknown" : String.join(" ", flags)));
            return;
        }
        String winCpu = System.getenv("PROCESSOR_IDENTIFIER");
        System.out.println("CPU Model     : " + (winCpu != null ? winCpu : "unknown"));
        System.out.println("Crypto Flags  : unreadable on this OS via pure Java");
    }

    private static void printStorageInfo(Path absPath) {
        Path existing = absPath;
        while (existing != null && !Files.exists(existing)) {
            existing = existing.getParent();
        }
        if (existing == null) {
            System.out.println("Target Path   : " + absPath + " (unresolvable)");
            return;
        }
        try {
            FileStore store = Files.getFileStore(existing);
            System.out.println("Target Path   : " + absPath);
            System.out.println("Filesystem    : " + store.type() + " (device=" + store.name() + ")");
            System.out.println("Free Space GiB: " + String.format(Locale.ROOT, "%.1f",
                    store.getUsableSpace() / (1024.0 * 1024.0 * 1024.0)));
            String nvmeStatus = detectNvme(store.name());
            System.out.println("On NVMe       : " + nvmeStatus);
        } catch (IOException e) {
            System.out.println("Filesystem    : unknown (" + e.getMessage() + ")");
        }
    }

    private static String detectNvme(String deviceName) {
        if (deviceName == null || deviceName.isEmpty()) {
            return "unknown";
        }
        String lower = deviceName.toLowerCase(Locale.ROOT);
        if (lower.contains("nvme")) {
            return "yes (" + deviceName + ")";
        }
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("linux") && deviceName.startsWith("/dev/")) {
            String out = runCommand("lsblk", "-ndo", "TRAN,ROTA", deviceName);
            if (out != null && !out.isBlank()) {
                boolean nvme = out.toLowerCase(Locale.ROOT).contains("nvme");
                return (nvme ? "yes" : "no") + " (lsblk: " + out.trim() + ")";
            }
        }
        return "unknown (device=" + deviceName + ")";
    }

    private static String runCommand(String... cmd) {
        try {
            Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line = br.readLine();
                p.waitFor();
                return line != null ? line.trim() : null;
            }
        } catch (Exception ignored) {
            return null;
        }
    }
}