import java.net.URI;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Scanner;
import java.util.Set;
import java.security.SecureRandom;

public class Main {
    private static final SecureRandom RANDOM = new SecureRandom();

    public static void main(String[] args) throws Exception {
        if (args.length > 0 && "release".equalsIgnoreCase(args[0])) {
            release(args);
            return;
        }
        if (args.length > 0 && "list".equalsIgnoreCase(args[0])) {
            listReports();
            return;
        }
        if (args.length > 0 && "verify".equalsIgnoreCase(args[0])) {
            verify(args);
            return;
        }

        if (args.length == 0) {
            System.out.print("Paste a link: ");
            args = new String[]{new Scanner(System.in).nextLine().trim()};
        }

        String link = args[0];
        if (link.isEmpty()) {
            System.out.println("No link given.");
            return;
        }

        String name = null;
        String referer = null;
        String cookie = null;
        boolean allowPrivate = false;
        boolean fast = false;
        Map<String, String> headers = new LinkedHashMap<>();

        for (int i = 1; i < args.length; i++) {
            switch (args[i]) {
                case "--referer" -> referer = requiredValue(args, ++i, "--referer");
                case "--cookie" -> cookie = requiredValue(args, ++i, "--cookie");
                case "--allow-private" -> allowPrivate = true;
                case "--fast" -> fast = true;
                case "--header" -> {
                    String value = requiredValue(args, ++i, "--header");
                    int separator = value.indexOf(':');
                    if (separator <= 0) {
                        throw new IllegalArgumentException(
                                "--header must be in the form \"Name: value\"");
                    }
                    headers.put(value.substring(0, separator).trim(),
                            value.substring(separator + 1).trim());
                }
                default -> {
                    if (name == null) {
                        name = args[i];
                    } else {
                        throw new IllegalArgumentException("Unexpected argument: " + args[i]);
                    }
                }
            }
        }

        if (name == null) {
            name = fileNameFrom(link);
        }
        name = sanitizeFilename(name);

        RequestOptions requestOptions = new RequestOptions(referer, cookie, headers);
        CookieManager cookieManager = new CookieManager(null, CookiePolicy.ACCEPT_ALL);
        HttpClient client = HttpClient.newBuilder()
                .cookieHandler(cookieManager)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();

        String id = createId();
        Path quarantineRoot = Path.of(System.getProperty("user.home"),
                ".traceget", "quarantine", id);
        Files.createDirectories(quarantineRoot);
        setOwnerOnly(quarantineRoot);
        Path quarantineFile = quarantineRoot.resolve(name + ".quarantine");

        Instant start = Instant.now();
        FileInspector.Inspection inspection =
                new Downloader(client, requestOptions, allowPrivate)
                        .download(link, quarantineFile);

        long size = Files.exists(quarantineFile)
                ? Files.size(quarantineFile)
                : 0;
        setOwnerOnly(quarantineFile);
        Instant end = Instant.now();
        NetworkInfo networkInfo = inspection.networkInfo();
        if (networkInfo != null) {
            networkInfo = updateCertificateHistory(
                    inspection.finalUri().getHost(), networkInfo);
        }
        ConsistencyChecker.Result consistency =
                fast
                        ? new ConsistencyChecker(client, requestOptions).skipped()
                        : new ConsistencyChecker(client, requestOptions)
                                .check(inspection.finalUri().toString(), quarantineFile);
        MagicCheck.Analysis fileAnalysis =
                new FileInspector(client, requestOptions, allowPrivate)
                        .analyzeDownloadedFile(
                                quarantineFile,
                                name,
                                inspection.contentType().orElse(""));
        Report report = new Report(
                id,
                link,
                inspection.finalUri().toString(),
                inspection.hops(),
                name,
                size,
                start,
                networkInfo,
                consistency,
                fileAnalysis
        );
        report.finish(end);
        Path reportPath = quarantineRoot.resolve("report.json");
        report.writeJson(reportPath);
        setOwnerOnly(reportPath);

        printCleanSummary(report);
        System.out.println("Quarantined: " + quarantineFile);
        System.out.println("Report: " + reportPath);
    }

    private static void release(String[] args) throws Exception {
        if (args.length < 2) {
            throw new IllegalArgumentException("Usage: release <id> [--out dir]");
        }
        String id = args[1];
        Path outDir = Path.of(System.getProperty("user.home"), "Downloads");
        for (int i = 2; i < args.length; i++) {
            if ("--out".equals(args[i])) {
                outDir = Path.of(requiredValue(args, ++i, "--out"));
            } else {
                throw new IllegalArgumentException("Unexpected argument: " + args[i]);
            }
        }

        Path quarantineDir = Path.of(System.getProperty("user.home"),
                ".traceget", "quarantine", id);
        Path reportPath = quarantineDir.resolve("report.json");
        if (!Files.isRegularFile(reportPath)) {
            throw new IllegalArgumentException("No saved report for id: " + id);
        }
        Report report = Report.readJson(reportPath);
        Path source = quarantineDir.resolve(report.getFilename() + ".quarantine");
        if (!Files.isRegularFile(source)) {
            throw new IllegalArgumentException("Quarantined file is missing: " + source);
        }

        if (report.isFlagged()) {
            System.out.print("This report has flagged items. Release anyway? [y/N] ");
            String answer = new Scanner(System.in).nextLine().trim();
            if (!answer.equalsIgnoreCase("y") && !answer.equalsIgnoreCase("yes")) {
                System.out.println("Release cancelled.");
                return;
            }
            report.setReleasedWithOverride("true");
            appendOverrideAndResign(reportPath);
        }

        Files.createDirectories(outDir);
        Path destination = outDir.resolve(report.getFilename());
        moveReplacing(source, destination);
        System.out.println("Released: " + destination);
    }

    private static void appendOverrideAndResign(Path reportPath) throws Exception {
        String json = Files.readString(reportPath);
        java.util.regex.Matcher signatureMatcher = java.util.regex.Pattern.compile(
                ",\\n\\s*\"signature\"\\s*:\\s*\"[0-9a-f]+\"\\n\\}\\s*$")
                .matcher(json);
        if (!signatureMatcher.find()) return;
        String unsignedWithOverride = signatureMatcher.replaceFirst(
                ",\n  \"released_with_override\": true\n}\n");
        Signer signer = new Signer();
        String signature = signer.sign(unsignedWithOverride);
        String signed = unsignedWithOverride.substring(
                        0, unsignedWithOverride.length() - 2)
                + ",\n  \"signature\": \"" + signature + "\"\n}\n";
        Files.writeString(reportPath, signed);
        setOwnerOnly(reportPath);
    }

    private static void verify(String[] args) throws Exception {
        if (args.length < 2) {
            throw new IllegalArgumentException("Usage: verify <id>");
        }
        Path reportPath = Path.of(System.getProperty("user.home"),
                ".traceget", "quarantine", args[1], "report.json");
        if (!Files.isRegularFile(reportPath)) {
            throw new IllegalArgumentException("No saved report for id: " + args[1]);
        }
        String json = Files.readString(reportPath);
        java.util.regex.Matcher signatureMatcher = java.util.regex.Pattern.compile(
                ",\\n\\s*\"signature\"\\s*:\\s*\"([0-9a-f]+)\"\\n\\}\\s*$")
                .matcher(json);
        if (!signatureMatcher.find()) {
            System.out.println("INVALID: report has no valid signature field");
            return;
        }
        String signature = signatureMatcher.group(1);
        String unsignedJson = signatureMatcher.replaceFirst("\n}\n");
        boolean valid = new Signer().verify(unsignedJson, signature);
        System.out.println(valid ? "VALID" : "INVALID");
    }

    private static void listReports() throws Exception {
        Path root = Path.of(System.getProperty("user.home"),
                ".traceget", "quarantine");
        if (!Files.isDirectory(root)) {
            System.out.println("No saved reports.");
            return;
        }
        try (var dirs = Files.list(root)) {
            var reports = dirs
                    .filter(Files::isDirectory)
                    .map(path -> path.resolve("report.json"))
                    .filter(Files::isRegularFile)
                    .map(path -> {
                        try {
                            return Report.readJson(path);
                        } catch (Exception e) {
                            return null;
                        }
                    })
                    .filter(report -> report != null)
                    .sorted((a, b) -> b.getId().compareTo(a.getId()))
                    .toList();

            if (reports.isEmpty()) {
                System.out.println("No saved reports.");
                return;
            }
            for (Report report : reports) {
                System.out.printf("%s  %s  %d bytes%n",
                        report.getId(), report.getFilename(), report.getSize());
                System.out.println("  " + report.getOriginalUrl());
                System.out.println("  -> " + report.getFinalUrl());
            }
        }
    }

    private static void printRedirectChain(Report report) {
        System.out.println("Redirect chain:");
        for (int i = 0; i < report.getHops().size(); i++) {
            RedirectHop hop = report.getHops().get(i);
            System.out.printf("  %d. %s  [%d]  %s  %d ms%n",
                    i + 1,
                    hop.url(),
                    hop.status(),
                    hop.resolvedIp(),
                    hop.durationMs());
        }
    }

    private static void printCleanSummary(Report report) {
        System.out.println("FILE");
        MagicCheck.Analysis file = report.getFileAnalysis();
        if (file != null) {
            System.out.printf("  Type: %s (extension: %s, content-type: %s)%n",
                    file.realType(), file.extension(), file.contentType());
            if (file.typeMismatch()) System.out.println("  [FLAG] type_mismatch");
            System.out.println("  SHA-256: " + file.hashes().get("SHA-256"));
            System.out.printf("  Entropy: %.3f whole, %.3f-%.3f blocks, %d > 7.5%n",
                    file.entropy().wholeFile(),
                    file.entropy().minBlock(),
                    file.entropy().maxBlock(),
                    file.entropy().blocksAbove75());
            if (!file.signatureMatches().isEmpty()) {
                System.out.println("  [FLAG] Signatures: "
                        + String.join(", ", file.signatureMatches()));
            }
            if (file.embeddedContent().mzInNonExe()
                    || file.embeddedContent().pdfJavaScript()
                    || file.embeddedContent().pdfLaunch()
                    || file.embeddedContent().vbaProject()) {
                System.out.println("  [FLAG] Embedded content: "
                        + (file.embeddedContent().mzInNonExe() ? "MZ " : "")
                        + (file.embeddedContent().pdfJavaScript() ? "PDF-JavaScript " : "")
                        + (file.embeddedContent().pdfLaunch() ? "PDF-Launch " : "")
                        + (file.embeddedContent().vbaProject() ? "VBA " : ""));
            }
        }

        NetworkInfo network = report.getNetworkInfo();
        if (network != null) {
            System.out.println("NETWORK");
            System.out.println("  DNS disagree: "
                    + (network.dnsDisagree() ? "[FLAG] true" : "false"));
            if (network.tls() != null) {
                System.out.println("  TLS: " + network.tls().protocol()
                        + " / " + network.tls().cipherSuite());
            }
            System.out.println("  Certificate changed: "
                    + network.certChangedSinceLastVisit());
            if ("true".equals(network.certChangedSinceLastVisit())) {
                System.out.println("  [FLAG] cert_changed_since_last_visit");
            }
            if (!network.missingSecurityHeaders().isEmpty()) {
                System.out.println("  Missing security headers: "
                        + String.join(", ", network.missingSecurityHeaders()));
            }
        }

        ConsistencyChecker.Result consistency = report.getConsistency();
        if (consistency != null) {
            System.out.println("SERVER");
            System.out.println("  Cloaking suspected: "
                    + (consistency.cloakingSuspected()
                            ? "[FLAG] true" : "false"));
            System.out.println("  Range consistent: "
                    + (consistency.rangeConsistent() ? "true" : "[FLAG] false"));
            System.out.println("  Changed during download: "
                    + (consistency.changedDuringDownload() ? "[FLAG] true" : "false"));
        }
        printRedirectChain(report);
    }

    private static NetworkInfo updateCertificateHistory(
            String host, NetworkInfo networkInfo
    ) throws Exception {
        if (networkInfo.tls() == null
                || networkInfo.tls().certificates().isEmpty()) {
            return networkInfo.withCertChange("false");
        }
        String fingerprint = networkInfo.tls().certificates().get(0).sha256Fingerprint();
        String key = host == null ? "" : host.toLowerCase();
        Path historyPath = Path.of(System.getProperty("user.home"),
                ".traceget", "certs.json");
        Files.createDirectories(historyPath.getParent());

        Map<String, String> history = new LinkedHashMap<>();
        if (Files.isRegularFile(historyPath)) {
            String json = Files.readString(historyPath);
            var pattern = java.util.regex.Pattern.compile(
                    "\"([^\"]+)\"\\s*:\\s*\"([^\"]+)\"");
            var matcher = pattern.matcher(json);
            while (matcher.find()) {
                history.put(unescapeJson(matcher.group(1)),
                        unescapeJson(matcher.group(2)));
            }
        }

        String previous = history.get(key);
        String certChange = previous == null
                ? "first_visit"
                : (previous.equals(fingerprint) ? "false" : "true");
        history.put(key, fingerprint);

        StringBuilder json = new StringBuilder("{\n");
        int index = 0;
        for (var entry : history.entrySet()) {
            json.append("  ").append(quoteJson(entry.getKey())).append(": ")
                    .append(quoteJson(entry.getValue()));
            if (++index < history.size()) json.append(',');
            json.append('\n');
        }
        json.append("}\n");
        Files.writeString(historyPath, json);
        setOwnerOnly(historyPath);
        return networkInfo.withCertChange(certChange);
    }

    private static String quoteJson(String value) {
        if (value == null) return "null";
        return "\"" + value
                .replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                + "\"";
    }

    private static String unescapeJson(String value) {
        return value.replace("\\\"", "\"")
                .replace("\\n", "\n")
                .replace("\\r", "\r")
                .replace("\\\\", "\\");
    }

    private static String createId() {
        long timestamp = System.currentTimeMillis();
        int random = RANDOM.nextInt(0x1000000);
        return timestamp + "-" + String.format("%06x", random);
    }

    private static void setOwnerOnly(Path path) {
        try {
            Files.setPosixFilePermissions(path,
                    Files.isDirectory(path)
                            ? Set.of(PosixFilePermission.OWNER_READ,
                                     PosixFilePermission.OWNER_WRITE,
                                     PosixFilePermission.OWNER_EXECUTE)
                            : Set.of(PosixFilePermission.OWNER_READ,
                                     PosixFilePermission.OWNER_WRITE));
        } catch (UnsupportedOperationException | java.io.IOException ignored) {
        }
    }

    private static void moveReplacing(Path source, Path destination) throws Exception {
        try {
            Files.move(source, destination,
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE);
        } catch (java.nio.file.AtomicMoveNotSupportedException e) {
            Files.move(source, destination,
                    StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static String sanitizeFilename(String name) {
        if (name == null) name = "downloaded.file";
        name = name.replace('\\', '/');
        int slash = name.lastIndexOf('/');
        if (slash >= 0) name = name.substring(slash + 1);
        name = name.replace("..", "");
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c >= 32 && c != 127 && c != '/' && c != '\\') {
                out.append(c);
            }
        }
        name = out.toString().trim();
        if (name.isEmpty() || ".".equals(name) || "..".equals(name)) {
            name = "downloaded.file";
        }
        if (name.length() > 150) name = name.substring(0, 150);
        return name;
    }

    private static String requiredValue(String[] args, int index, String option) {
        if (index >= args.length) {
            throw new IllegalArgumentException(option + " requires a value");
        }
        return args[index];
    }

    private static String fileNameFrom(String link) {
        String path = URI.create(link).getPath();
        String name = path == null ? "" : path.substring(path.lastIndexOf('/') + 1);
        if (name.isEmpty() || name.equals(".") || name.equals("..")) {
            return "downloaded.file";
        }
        return name;
    }
}
