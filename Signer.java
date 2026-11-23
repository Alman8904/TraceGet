import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.SecureRandom;
import java.util.Set;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public class Signer {
    private final Path keyPath;
    private final byte[] key;

    public Signer() throws Exception {
        this(Path.of(System.getProperty("user.home"), ".traceget", "key"));
    }

    public Signer(Path keyPath) throws Exception {
        this.keyPath = keyPath;
        Files.createDirectories(keyPath.getParent());
        if (!Files.exists(keyPath)) {
            byte[] newKey = new byte[32];
            new SecureRandom().nextBytes(newKey);
            Files.write(keyPath, newKey);
            setOwnerOnly(keyPath);
        }
        this.key = Files.readAllBytes(keyPath);
        if (key.length != 32) {
            throw new IllegalArgumentException("Signing key must contain 32 bytes");
        }
    }

    public String sign(String unsignedJson) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        byte[] digest = mac.doFinal(unsignedJson.getBytes(StandardCharsets.UTF_8));
        StringBuilder hex = new StringBuilder();
        for (byte value : digest) hex.append(String.format("%02x", value & 0xff));
        return hex.toString();
    }

    public boolean verify(String unsignedJson, String signature) throws Exception {
        return sign(unsignedJson).equals(signature);
    }

    private static void setOwnerOnly(Path path) {
        try {
            Files.setPosixFilePermissions(path,
                    Set.of(PosixFilePermission.OWNER_READ,
                            PosixFilePermission.OWNER_WRITE));
        } catch (UnsupportedOperationException | java.io.IOException ignored) {
        }
    }
}
