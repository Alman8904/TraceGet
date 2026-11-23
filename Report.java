import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class Report {
    private final String id;
    private final String originalUrl;
    private final String finalUrl;
    private final List<RedirectHop> hops;
    private final String filename;
    private final long size;
    private final Instant startTime;
    private Instant endTime;
    private final NetworkInfo networkInfo;
    private final ConsistencyChecker.Result consistency;
    private final MagicCheck.Analysis fileAnalysis;
    private String releasedWithOverride;
    private String signature;
    private boolean flagged;

    public Report(String id, String originalUrl, String finalUrl,
                  List<RedirectHop> hops, String filename, long size,
                  Instant startTime) {
        this(id, originalUrl, finalUrl, hops, filename, size, startTime, null, null, null);
    }

    public Report(String id, String originalUrl, String finalUrl,
                  List<RedirectHop> hops, String filename, long size,
                  Instant startTime, NetworkInfo networkInfo) {
        this(id, originalUrl, finalUrl, hops, filename, size, startTime,
                networkInfo, null, null);
    }

    public Report(String id, String originalUrl, String finalUrl,
                  List<RedirectHop> hops, String filename, long size,
                  Instant startTime, NetworkInfo networkInfo,
                  ConsistencyChecker.Result consistency) {
        this(id, originalUrl, finalUrl, hops, filename, size, startTime,
                networkInfo, consistency, null);
    }

    public Report(String id, String originalUrl, String finalUrl,
                  List<RedirectHop> hops, String filename, long size,
                  Instant startTime, NetworkInfo networkInfo,
                  ConsistencyChecker.Result consistency,
                  MagicCheck.Analysis fileAnalysis) {
        this.id = id;
        this.originalUrl = originalUrl;
        this.finalUrl = finalUrl;
        this.hops = new ArrayList<>(hops);
        this.filename = filename;
        this.size = size;
        this.startTime = startTime;
        this.endTime = startTime;
        this.networkInfo = networkInfo;
        this.consistency = consistency;
        this.fileAnalysis = fileAnalysis;
    }

    public String getId() { return id; }
    public String getOriginalUrl() { return originalUrl; }
    public String getFinalUrl() { return finalUrl; }
    public List<RedirectHop> getHops() { return hops; }
    public String getFilename() { return filename; }
    public long getSize() { return size; }
    public Instant getStartTime() { return startTime; }
    public Instant getEndTime() { return endTime; }
    public MagicCheck.Analysis getFileAnalysis() { return fileAnalysis; }
    public NetworkInfo getNetworkInfo() { return networkInfo; }
    public ConsistencyChecker.Result getConsistency() { return consistency; }
    public String getReleasedWithOverride() { return releasedWithOverride; }
    public String getSignature() { return signature; }
    public boolean isFlagged() { return flagged; }

    public void setReleasedWithOverride(String value) {
        releasedWithOverride = value;
        signature = null;
    }

    public void finish(Instant endTime) {
        this.endTime = endTime;
    }

    public void writeJson(Path path) throws Exception {
        StringBuilder json = new StringBuilder();
        json.append("{\n");
        field(json, 2, "id", id, true, false);
        field(json, 2, "originalUrl", originalUrl, true, false);
        field(json, 2, "finalUrl", finalUrl, true, false);
        json.append("  \"hops\": [");
        if (!hops.isEmpty()) json.append('\n');
        for (int i = 0; i < hops.size(); i++) {
            RedirectHop hop = hops.get(i);
            json.append("    {\n");
            field(json, 6, "url", hop.url(), true, false);
            field(json, 6, "status", String.valueOf(hop.status()), false, false);
            json.append("      \"responseHeaders\": {");
            if (!hop.responseHeaders().isEmpty()) json.append('\n');
            int headerIndex = 0;
            for (var entry : hop.responseHeaders().entrySet()) {
                json.append("        ").append(quote(entry.getKey()))
                        .append(": ").append(quote(entry.getValue()));
                if (++headerIndex < hop.responseHeaders().size()) json.append(',');
                json.append('\n');
            }
            json.append("      },\n");
            field(json, 6, "resolvedIp", hop.resolvedIp(), true, false);
            field(json, 6, "durationMs", String.valueOf(hop.durationMs()), false, true);
            json.append("    }");
            if (i + 1 < hops.size()) json.append(',');
            json.append('\n');
        }
        json.append("  ],\n");
        field(json, 2, "filename", filename, true, false);
        field(json, 2, "size", String.valueOf(size), false, false);
        field(json, 2, "startTime", startTime.toString(), true, false);
        if (networkInfo != null) {
            field(json, 2, "endTime", endTime.toString(), true, false);
            appendNetworkInfo(json);
            if (consistency != null) {
                json.setLength(json.length() - 1);
                json.append(",\n");
                appendConsistency(json);
            }
        } else {
            if (consistency != null) {
                field(json, 2, "endTime", endTime.toString(), true, false);
                appendConsistency(json);
            } else {
                field(json, 2, "endTime", endTime.toString(), true, true);
            }
        }
        if (fileAnalysis != null) {
            json.setLength(json.length() - 1);
            json.append(",\n");
            appendFileAnalysis(json);
        }
        if (releasedWithOverride != null) {
            json.setLength(json.length() - 1);
            json.append(",\n");
            field(json, 2, "released_with_override",
                    releasedWithOverride, true, true);
        }
        if (json.length() > 0 && json.charAt(json.length() - 1) == '\n') {
            json.setLength(json.length() - 1);
        }
        json.append("\n}\n");
        String unsignedJson = json.toString();
        if (signature == null) {
            Signer signer = new Signer();
            signature = signer.sign(unsignedJson);
        }
        json.setLength(json.length() - 2);
        json.append(",\n");
        field(json, 2, "signature", signature, true, true);
        json.append("}\n");
        Files.writeString(path, json, StandardCharsets.UTF_8);
    }

    private static void field(StringBuilder json, int indent, String name,
                              String value, boolean stringValue, boolean last) {
        json.append(" ".repeat(indent)).append(quote(name)).append(": ");
        json.append(stringValue ? quote(value) : value);
        json.append(last ? "\n" : ",\n");
    }

    private void appendNetworkInfo(StringBuilder json) {
        json.append("  ").append(quote("network")).append(": {\n");
        json.append("    ").append(quote("dns")).append(": {\n");
        int resolverCount = 0;
        for (var entry : networkInfo.dnsAnswers().entrySet()) {
            json.append("      ").append(quote(entry.getKey())).append(": [");
            for (int i = 0; i < entry.getValue().size(); i++) {
                if (i > 0) json.append(", ");
                json.append(quote(entry.getValue().get(i)));
            }
            json.append("],");
            resolverCount++;
            json.append('\n');
        }
        json.append("      ").append(quote("dns_disagree")).append(": ")
                .append(networkInfo.dnsDisagree()).append("\n");
        json.append("    },\n");

        json.append("    ").append(quote("tls")).append(": ");
        if (networkInfo.tls() == null) {
            json.append("null,\n");
        } else {
            NetworkInfo.TlsInfo tls = networkInfo.tls();
            json.append("{\n");
            field(json, 6, "protocol", tls.protocol(), true, false);
            field(json, 6, "cipherSuite", tls.cipherSuite(), true, false);
            json.append("      ").append(quote("certificateChain")).append(": [");
            if (!tls.certificates().isEmpty()) json.append('\n');
            for (int i = 0; i < tls.certificates().size(); i++) {
                NetworkInfo.CertificateInfo cert = tls.certificates().get(i);
                json.append("        {\n");
                field(json, 10, "subject", cert.subject(), true, false);
                field(json, 10, "issuer", cert.issuer(), true, false);
                field(json, 10, "notBefore", cert.notBefore(), true, false);
                field(json, 10, "notAfter", cert.notAfter(), true, false);
                field(json, 10, "serial", cert.serial(), true, false);
                json.append("          ").append(quote("sans")).append(": [");
                for (int j = 0; j < cert.sans().size(); j++) {
                    if (j > 0) json.append(", ");
                    json.append(quote(cert.sans().get(j)));
                }
                json.append("],\n");
                field(json, 10, "keyAlgorithm", cert.keyAlgorithm(), true, false);
                field(json, 10, "keySize", String.valueOf(cert.keySize()), false, false);
                field(json, 10, "sha256Fingerprint", cert.sha256Fingerprint(), true, false);
                if (cert.leafAgeDays() == null) {
                    field(json, 10, "leafAgeDays", "null", false, true);
                } else {
                    field(json, 10, "leafAgeDays",
                            String.valueOf(cert.leafAgeDays()), false, true);
                }
                json.append("        }");
                if (i + 1 < tls.certificates().size()) json.append(',');
                json.append('\n');
            }
            json.append("      ]\n");
            json.append("    },\n");
        }

        json.append("    ").append(quote("cert_changed_since_last_visit"))
                .append(": ");
        String certChange = networkInfo.certChangedSinceLastVisit();
        if ("first_visit".equals(certChange)) {
            json.append(quote(certChange));
        } else if ("true".equals(certChange) || "false".equals(certChange)) {
            json.append(certChange);
        } else {
            json.append("null");
        }
        json.append(",\n");
        json.append("    ").append(quote("finalResponseHeaders")).append(": {");
        if (!networkInfo.finalHeaders().isEmpty()) json.append('\n');
        int headerIndex = 0;
        for (var entry : networkInfo.finalHeaders().entrySet()) {
            json.append("      ").append(quote(entry.getKey())).append(": ")
                    .append(quote(entry.getValue()));
            if (++headerIndex < networkInfo.finalHeaders().size()) json.append(',');
            json.append('\n');
        }
        json.append("    },\n");
        field(json, 4, "serverHeader",
                networkInfo.serverHeader() == null ? "" : networkInfo.serverHeader(),
                true, false);
        json.append("    ").append(quote("missingSecurityHeaders")).append(": [");
        for (int i = 0; i < networkInfo.missingSecurityHeaders().size(); i++) {
            if (i > 0) json.append(", ");
            json.append(quote(networkInfo.missingSecurityHeaders().get(i)));
        }
        json.append("],\n");
        json.append("    ").append(quote("timing")).append(": {\n");
        field(json, 6, "dnsLookupMs",
                String.valueOf(networkInfo.timing().dnsLookupMs()), false, false);
        field(json, 6, "connectMs",
                String.valueOf(networkInfo.timing().connectMs()), false, false);
        field(json, 6, "totalMs",
                String.valueOf(networkInfo.timing().totalMs()), false, true);
        json.append("    },\n");
        field(json, 4, "reverseDns", networkInfo.reverseDns(), true, true);
        json.append("  }\n");
    }

    private void appendConsistency(StringBuilder json) {
        json.append("  ").append(quote("consistency")).append(": {\n");
        field(json, 4, "skipped",
                String.valueOf(consistency.skipped()), false, false);
        json.append("    ").append(quote("identities")).append(": [");
        if (!consistency.identities().isEmpty()) json.append('\n');
        for (int i = 0; i < consistency.identities().size(); i++) {
            ConsistencyChecker.IdentitySample sample =
                    consistency.identities().get(i);
            json.append("      {\n");
            field(json, 8, "name", sample.name(), true, false);
            field(json, 8, "status", String.valueOf(sample.status()), false, false);
            field(json, 8, "contentType", sample.contentType(), true, false);
            field(json, 8, "contentLength", sample.contentLength(), true, false);
            field(json, 8, "sha256", sample.sha256(), true, true);
            json.append("      }");
            if (i + 1 < consistency.identities().size()) json.append(',');
            json.append('\n');
        }
        json.append("    ],\n");
        field(json, 4, "cloaking_suspected",
                String.valueOf(consistency.cloakingSuspected()), false, false);
        field(json, 4, "range_consistent",
                String.valueOf(consistency.rangeConsistent()), false, false);
        field(json, 4, "changed_during_download",
                String.valueOf(consistency.changedDuringDownload()), false, true);
        json.append("  }\n");
    }

    private void appendFileAnalysis(StringBuilder json) {
        json.append("  ").append(quote("file")).append(": {\n");
        json.append("    ").append(quote("hashes")).append(": {\n");
        int hashIndex = 0;
        for (var entry : fileAnalysis.hashes().entrySet()) {
            json.append("      ").append(quote(entry.getKey())).append(": ")
                    .append(quote(entry.getValue()));
            if (++hashIndex < fileAnalysis.hashes().size()) json.append(',');
            json.append('\n');
        }
        json.append("    },\n");
        field(json, 4, "realType", fileAnalysis.realType(), true, false);
        field(json, 4, "extension", fileAnalysis.extension(), true, false);
        field(json, 4, "contentType", fileAnalysis.contentType(), true, false);
        field(json, 4, "type_mismatch",
                String.valueOf(fileAnalysis.typeMismatch()), false, false);

        json.append("    ").append(quote("entropy")).append(": {\n");
        field(json, 6, "wholeFile",
                String.valueOf(fileAnalysis.entropy().wholeFile()), false, false);
        field(json, 6, "minBlock",
                String.valueOf(fileAnalysis.entropy().minBlock()), false, false);
        field(json, 6, "maxBlock",
                String.valueOf(fileAnalysis.entropy().maxBlock()), false, false);
        field(json, 6, "avgBlock",
                String.valueOf(fileAnalysis.entropy().avgBlock()), false, false);
        field(json, 6, "blocksAbove75",
                String.valueOf(fileAnalysis.entropy().blocksAbove75()), false, true);
        json.append("    },\n");

        json.append("    ").append(quote("strings")).append(": {\n");
        appendStringList(json, "printable", fileAnalysis.strings().printable());
        appendStringList(json, "urls", fileAnalysis.strings().urls());
        appendStringList(json, "ipv4", fileAnalysis.strings().ipv4());
        appendStringList(json, "domains", fileAnalysis.strings().domains());
        appendStringList(json, "emails", fileAnalysis.strings().emails());
        json.append("    },\n");

        json.append("    ").append(quote("embeddedContent")).append(": {\n");
        field(json, 6, "mzInNonExe",
                String.valueOf(fileAnalysis.embeddedContent().mzInNonExe()), false, false);
        field(json, 6, "pdfJavaScript",
                String.valueOf(fileAnalysis.embeddedContent().pdfJavaScript()), false, false);
        field(json, 6, "pdfLaunch",
                String.valueOf(fileAnalysis.embeddedContent().pdfLaunch()), false, false);
        field(json, 6, "vbaProject",
                String.valueOf(fileAnalysis.embeddedContent().vbaProject()), false, true);
        json.append("    },\n");
        json.append("    ").append(quote("signatureMatches")).append(": [");
        for (int i = 0; i < fileAnalysis.signatureMatches().size(); i++) {
            if (i > 0) json.append(", ");
            json.append(quote(fileAnalysis.signatureMatches().get(i)));
        }
        json.append("]\n");
        json.append("  }\n");
    }

    private void appendStringList(StringBuilder json, String name, List<String> values) {
        json.append("      ").append(quote(name)).append(": [");
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) json.append(", ");
            json.append(quote(values.get(i)));
        }
        json.append("]");
        json.append(name.equals("emails") ? "\n" : ",\n");
    }

    private static String quote(String value) {
        if (value == null) return "null";
        StringBuilder out = new StringBuilder("\"");
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
                    else out.append(c);
                }
            }
        }
        return out.append('"').toString();
    }

    public static Report readJson(Path path) throws IOException {
        String json = Files.readString(path, StandardCharsets.UTF_8);
        String id = stringField(json, "id");
        String original = stringField(json, "originalUrl");
        String finalUrl = stringField(json, "finalUrl");
        String filename = stringField(json, "filename");
        long size = longField(json, "size");
        String start = stringField(json, "startTime");
        String end = stringField(json, "endTime");
        String signatureValue = stringField(json, "signature");
        String released = stringField(json, "released_with_override");
        Report report = new Report(
                id, original, finalUrl, List.of(), filename, size,
                start == null ? Instant.EPOCH : Instant.parse(start)
        );
        report.signature = signatureValue;
        report.releasedWithOverride = released;
        report.flagged = containsFlag(json);
        if (end != null) report.finish(Instant.parse(end));
        return report;
    }

    private static boolean containsFlag(String json) {
        return json.contains("\"type_mismatch\": true")
                || json.contains("\"cloaking_suspected\": true")
                || json.contains("\"dns_disagree\": true")
                || json.contains("\"cert_changed_since_last_visit\": true")
                || json.contains("\"range_consistent\": false")
                || Pattern.compile("\"signatureMatches\"\\s*:\\s*\\[(?!\\s*\\])")
                        .matcher(json).find();
    }

    private static String stringField(String json, String name) {
        Pattern pattern = Pattern.compile(
                "\"" + Pattern.quote(name) + "\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");
        Matcher matcher = pattern.matcher(json);
        if (!matcher.find()) return null;
        return unescape(matcher.group(1));
    }

    private static long longField(String json, String name) {
        Pattern pattern = Pattern.compile(
                "\"" + Pattern.quote(name) + "\"\\s*:\\s*(-?\\d+)");
        Matcher matcher = pattern.matcher(json);
        return matcher.find() ? Long.parseLong(matcher.group(1)) : 0;
    }

    private static String unescape(String value) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '\\' && i + 1 < value.length()) {
                char escaped = value.charAt(++i);
                out.append(switch (escaped) {
                    case '"' -> '"';
                    case '\\' -> '\\';
                    case 'b' -> '\b';
                    case 'f' -> '\f';
                    case 'n' -> '\n';
                    case 'r' -> '\r';
                    case 't' -> '\t';
                    default -> escaped;
                });
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }
}
