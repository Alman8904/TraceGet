import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public class MagicCheck {

    private static final Map<String, byte[]> SIGNATURES = Map.of(
            "jpg",  new byte[]{(byte) 0xFF, (byte) 0xD8, (byte) 0xFF},
            "jpeg", new byte[]{(byte) 0xFF, (byte) 0xD8, (byte) 0xFF},
            "png",  new byte[]{(byte) 0x89, 0x50, 0x4E, 0x47},
            "gif",  new byte[]{'G', 'I', 'F', '8'},
            "pdf",  new byte[]{'%', 'P', 'D', 'F'},
            "zip",  new byte[]{0x50, 0x4B, 0x03, 0x04}
    );

    // returns null if fine, otherwise a reason to abort
    public static String check(String fileName, byte[] data, int len) {
        int dot = fileName.lastIndexOf('.');
        String ext = dot < 0 ? "" : fileName.substring(dot + 1).toLowerCase();

        byte[] expected = SIGNATURES.get(ext);
        if (expected == null || startsWith(data, len, expected)) {
            return null;
        }

        boolean exe = startsWith(data, len, new byte[]{'M', 'Z'})
                || startsWith(data, len, new byte[]{0x7F, 'E', 'L', 'F'});

        return "file is named ." + ext + " but its content is "
                + (exe ? "an executable program" : "not a ." + ext + " file");
    }

    private static boolean startsWith(byte[] data, int len, byte[] sig) {
        if (len < sig.length) return false;
        for (int i = 0; i < sig.length; i++) {
            if (data[i] != sig[i]) return false;
        }
        return true;
    }

    public record Analysis(
            Map<String, String> hashes,
            String realType,
            String extension,
            String contentType,
            boolean typeMismatch,
            EntropyInfo entropy,
            ExtractedStrings strings,
            EmbeddedFlags embeddedContent,
            List<String> signatureMatches
    ) {}

    public record EntropyInfo(
            double wholeFile,
            double minBlock,
            double maxBlock,
            double avgBlock,
            int blocksAbove75
    ) {}

    public record ExtractedStrings(
            List<String> printable,
            List<String> urls,
            List<String> ipv4,
            List<String> domains,
            List<String> emails
    ) {}

    public record EmbeddedFlags(
            boolean mzInNonExe,
            boolean pdfJavaScript,
            boolean pdfLaunch,
            boolean vbaProject
    ) {}

    public static Analysis analyze(
            Path file, String filename, String contentType
    ) throws Exception {
        byte[] data = Files.readAllBytes(file);
        String realType = detectRealType(data);
        String extension = "";
        int dot = filename.lastIndexOf('.');
        if (dot >= 0) extension = filename.substring(dot + 1).toLowerCase(Locale.ROOT);
        boolean mismatch = !extension.isEmpty()
                && realType != null
                && !extensionMatches(realType, extension);
        if (contentType != null) {
            String normalized = contentType.toLowerCase(Locale.ROOT);
            String mimeType = normalized.split(";")[0].trim();
            if (!mimeTypeExpected(realType, mimeType)) mismatch = true;
        }

        Map<String, String> hashes = new LinkedHashMap<>();
        for (String algorithm : List.of("MD5", "SHA-1", "SHA-256")) {
            byte[] digest = MessageDigest.getInstance(algorithm).digest(data);
            StringBuilder hex = new StringBuilder();
            for (byte value : digest) hex.append(String.format("%02x", value & 0xff));
            hashes.put(algorithm, hex.toString());
        }

        EntropyInfo entropy = entropy(data);
        ExtractedStrings extracted = extractStrings(data);
        EmbeddedFlags embedded = embeddedFlags(data, realType, file);
        List<String> signatureMatches = signatureMatches(data);
        return new Analysis(
                hashes, realType, extension,
                contentType == null ? "" : contentType,
                mismatch, entropy, extracted, embedded, signatureMatches);
    }

    private static String detectRealType(byte[] data) {
        if (startsWith(data, data.length, new byte[]{(byte)0xFF,(byte)0xD8,(byte)0xFF})) return "jpg";
        if (startsWith(data, data.length, new byte[]{(byte)0x89,'P','N','G'})) return "png";
        if (startsWith(data, data.length, "GIF8".getBytes(StandardCharsets.US_ASCII))) return "gif";
        if (startsWith(data, data.length, "%PDF".getBytes(StandardCharsets.US_ASCII))) return "pdf";
        if (startsWith(data, data.length, new byte[]{0x50,0x4B,3,4})
                || startsWith(data, data.length, new byte[]{0x50,0x4B,5,6})
                || startsWith(data, data.length, new byte[]{0x50,0x4B,7,8})) return "zip";
        if (startsWith(data, data.length, new byte[]{'M','Z'})) return "exe";
        if (startsWith(data, data.length, new byte[]{0x7F,'E','L','F'})) return "elf";
        if (startsWith(data, data.length,
                new byte[]{0x37,0x7A,(byte)0xBC,(byte)0xAF,0x27,0x1C})) return "7z";
        if (startsWith(data, data.length,
                new byte[]{'R','a','r','!',0x1A,0x07})) return "rar";
        if (startsWith(data, data.length, new byte[]{0x1f,(byte)0x8b})) return "gzip";
        if (startsWith(data, data.length, "<!DOCTYPE html".getBytes(StandardCharsets.US_ASCII))
                || startsWith(data, data.length, "<html".getBytes(StandardCharsets.US_ASCII))) return "html";
        if (startsWith(data, data.length, "#!".getBytes(StandardCharsets.US_ASCII))) return "script";
        return "unknown";
    }

    private static boolean extensionMatches(String realType, String extension) {
        if ("jpg".equals(realType)) return extension.equals("jpg") || extension.equals("jpeg");
        if ("zip".equals(realType)) return extension.equals("zip")
                || extension.equals("docx") || extension.equals("xlsx")
                || extension.equals("pptx") || extension.equals("jar");
        return realType.equals(extension)
                || ("script".equals(realType) && extension.equals("sh"));
    }

    private static boolean mimeTypeExpected(String realType, String mimeType) {
        if (realType == null || "unknown".equals(realType)) return true;
        return switch (realType) {
            case "pdf" -> mimeType.contains("pdf");
            case "png" -> mimeType.equals("image/png");
            case "jpg" -> mimeType.equals("image/jpeg");
            case "gif" -> mimeType.equals("image/gif");
            case "zip" -> mimeType.contains("zip") || mimeType.contains("officedocument");
            case "exe" -> mimeType.contains("exe") || mimeType.contains("octet-stream");
            case "elf" -> mimeType.contains("octet-stream");
            case "gzip" -> mimeType.contains("gzip") || mimeType.contains("octet-stream");
            case "html" -> mimeType.contains("html");
            default -> mimeType.contains("octet-stream") || mimeType.isEmpty();
        };
    }

    private static EntropyInfo entropy(byte[] data) {
        double whole = shannon(data);
        double sum = 0;
        double min = Double.MAX_VALUE;
        double max = 0;
        int above = 0;
        int count = 0;
        for (int offset = 0; offset < data.length; offset += 65536) {
            int len = Math.min(65536, data.length - offset);
            byte[] block = new byte[len];
            System.arraycopy(data, offset, block, 0, len);
            double value = shannon(block);
            min = Math.min(min, value);
            max = Math.max(max, value);
            sum += value;
            if (value > 7.5) above++;
            count++;
        }
        if (count == 0) min = 0;
        return new EntropyInfo(whole, min, max, count == 0 ? 0 : sum / count, above);
    }

    private static double shannon(byte[] data) {
        if (data.length == 0) return 0;
        int[] counts = new int[256];
        for (byte value : data) counts[value & 0xff]++;
        double entropy = 0;
        for (int count : counts) {
            if (count == 0) continue;
            double p = (double) count / data.length;
            entropy -= p * (Math.log(p) / Math.log(2));
        }
        return entropy;
    }

    private static ExtractedStrings extractStrings(byte[] data) {
        String text = printableText(data);
        List<String> printable = new ArrayList<>();
        Matcher printableMatcher = Pattern.compile("[\\x20-\\x7E]{6,}")
                .matcher(text);
        while (printableMatcher.find() && printable.size() < 200) {
            printable.add(printableMatcher.group());
        }
        List<String> urls = capped(Pattern.compile(
                "(?:https?://)[A-Za-z0-9._~:/?#\\[\\]@!$&'()*+,;=%-]+"),
                text, 200);
        List<String> ipv4 = capped(Pattern.compile(
                "(?<![0-9])(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})(?:\\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})){3}(?![0-9])"),
                text, 200);
        List<String> domains = capped(Pattern.compile(
                "(?<![A-Za-z0-9.-])(?:[A-Za-z0-9-]+\\.)+(?:[A-Za-z]{2,63})(?![A-Za-z0-9.-])"),
                text, 200);
        List<String> emails = capped(Pattern.compile(
                "[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+"),
                text, 200);
        return new ExtractedStrings(printable, urls, ipv4, domains, emails);
    }

    private static String printableText(byte[] data) {
        StringBuilder out = new StringBuilder();
        for (byte value : data) {
            int c = value & 0xff;
            out.append(c >= 32 && c <= 126 ? (char)c : '\n');
        }
        return out.toString();
    }

    private static List<String> capped(Pattern pattern, String text, int cap) {
        List<String> values = new ArrayList<>();
        Matcher matcher = pattern.matcher(text);
        while (matcher.find() && values.size() < cap) {
            String value = matcher.group();
            if (!values.contains(value)) values.add(value);
        }
        return values;
    }

    private static EmbeddedFlags embeddedFlags(byte[] data, String realType, Path file) {
        boolean mz = false;
        for (int i = 1; i < data.length - 1; i++) {
            if (data[i] == 'M' && data[i + 1] == 'Z') {
                mz = true;
                break;
            }
        }
        String ascii = printableText(data).toLowerCase(Locale.ROOT);
        boolean javaScript = "pdf".equals(realType) && ascii.contains("/javascript");
        boolean launch = "pdf".equals(realType) && ascii.contains("/launch");
        boolean vba = false;
        if ("zip".equals(realType)) {
            try (ZipInputStream zip = new ZipInputStream(Files.newInputStream(file))) {
                ZipEntry entry;
                while ((entry = zip.getNextEntry()) != null) {
                    if (entry.getName().toLowerCase(Locale.ROOT).endsWith("vbaproject.bin")) {
                        vba = true;
                        break;
                    }
                }
            } catch (IOException ignored) {
            }
        }
        return new EmbeddedFlags(
                mz && !"exe".equals(realType),
                javaScript, launch, vba);
    }

    private static List<String> signatureMatches(byte[] data) throws IOException {
        Path rules = Path.of(System.getProperty("user.home"), ".traceget", "rules.txt");
        Files.createDirectories(rules.getParent());
        if (!Files.exists(rules)) {
            Files.writeString(rules,
                    "EICAR-Test-File|X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
                    StandardCharsets.UTF_8);
        }
        String haystack = new String(data, StandardCharsets.ISO_8859_1);
        List<String> matches = new ArrayList<>();
        for (String line : Files.readAllLines(rules, StandardCharsets.UTF_8)) {
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue;
            int separator = trimmed.indexOf('|');
            if (separator <= 0) continue;
            String name = trimmed.substring(0, separator).trim();
            String substring = trimmed.substring(separator + 1);
            if (!substring.isEmpty() && haystack.contains(substring)) matches.add(name);
        }
        return matches;
    }
}