package br.com.lobo.nativo;
import java.io.InputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Set;
import java.util.HashSet;
import java.util.Arrays;
import java.util.Collections;
final class HashScanner {
    // Hashes experimentais do APK 0.4; procedência não validada.
    private static final Set<String> HASHES = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
        "224dde5d1f9fde6a239205b9c5e44f207f4a8abaf7df8a0e91c3231ef022064e",
        "409558f7cbdc9bd49328438e11964cdf58f5147ea3f195cd156e9c7c4a6f5438",
        "991c0d17eea2c235c26b663a8b9e04555bf3d82c400e128a5819d1375ca5cac9"
    )));
    static String sha256(InputStream stream) throws IOException, NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] buffer = new byte[65536];
        int n;
        while ((n = stream.read(buffer)) != -1) {
            if (Thread.currentThread().isInterrupted()) throw new IOException("Interrompido");
            digest.update(buffer, 0, n);
        }
        StringBuilder hex = new StringBuilder(64);
        for (byte b : digest.digest()) {
            hex.append(Character.forDigit((b & 255) >>> 4, 16));
            hex.append(Character.forDigit(b & 15, 16));
        }
        return hex.toString();
    }
    static boolean matches(String hash) { return HASHES.contains(hash); }
    private HashScanner() {}
}
