import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

public record NetworkInfo(
        Map<String, List<String>> dnsAnswers,
        boolean dnsDisagree,
        TlsInfo tls,
        String certChangedSinceLastVisit,
        Map<String, String> finalHeaders,
        String serverHeader,
        List<String> missingSecurityHeaders,
        Timing timing,
        String reverseDns
) {
    public NetworkInfo withCertChange(String certChange) {
        return new NetworkInfo(dnsAnswers, dnsDisagree, tls, certChange,
                finalHeaders, serverHeader, missingSecurityHeaders, timing,
                reverseDns);
    }

    public record Timing(long dnsLookupMs, long connectMs, long totalMs) {}

    public record TlsInfo(
            String protocol,
            String cipherSuite,
            List<CertificateInfo> certificates
    ) {}

    public record CertificateInfo(
            String subject,
            String issuer,
            String notBefore,
            String notAfter,
            String serial,
            List<String> sans,
            String keyAlgorithm,
            int keySize,
            String sha256Fingerprint,
            Long leafAgeDays
    ) {}

    public static CertificateInfo certificateInfo(
            X509Certificate certificate, boolean leaf
    ) {
        String subject = certificate.getSubjectX500Principal().getName();
        String issuer = certificate.getIssuerX500Principal().getName();
        List<String> sans = new ArrayList<>();
        try {
            var entries = certificate.getSubjectAlternativeNames();
            if (entries != null) {
                for (var entry : entries) {
                    if (entry.size() >= 2 && entry.get(1) != null) {
                        sans.add(String.valueOf(entry.get(1)));
                    }
                }
            }
        } catch (Exception ignored) {
        }

        int keySize = keySize(certificate);
        String fingerprint = sha256Fingerprint(certificate);
        Long leafAge = leaf
                ? ChronoUnit.DAYS.between(
                        certificate.getNotBefore().toInstant(),
                        Instant.now())
                : null;
        return new CertificateInfo(
                subject,
                issuer,
                certificate.getNotBefore().toInstant().toString(),
                certificate.getNotAfter().toInstant().toString(),
                certificate.getSerialNumber().toString(16),
                List.copyOf(sans),
                certificate.getPublicKey().getAlgorithm(),
                keySize,
                fingerprint,
                leafAge
        );
    }

    private static int keySize(X509Certificate certificate) {
        String key = certificate.getPublicKey().toString();
        java.util.regex.Matcher matcher =
                java.util.regex.Pattern.compile("(\\d+)\\s*(?:bits|bit)")
                        .matcher(key);
        if (matcher.find()) return Integer.parseInt(matcher.group(1));
        if (certificate.getPublicKey() instanceof java.security.interfaces.RSAKey rsa) {
            return rsa.getModulus().bitLength();
        }
        if (certificate.getPublicKey() instanceof java.security.interfaces.DSAKey dsa) {
            return dsa.getParams().getP().bitLength();
        }
        if (certificate.getPublicKey() instanceof java.security.interfaces.ECKey ec) {
            return ec.getParams().getCurve().getField().getFieldSize();
        }
        return 0;
    }

    private static String sha256Fingerprint(X509Certificate certificate) {
        try {
            byte[] encoded = java.security.MessageDigest
                    .getInstance("SHA-256")
                    .digest(certificate.getEncoded());
            StringBuilder out = new StringBuilder();
            for (byte value : encoded) {
                if (!out.isEmpty()) out.append(':');
                out.append(String.format("%02X", value & 0xff));
            }
            return out.toString();
        } catch (Exception e) {
            return "";
        }
    }

    public static List<String> parseDnsAnswers(String json) {
        List<String> answers = new ArrayList<>();
        java.util.regex.Pattern pattern =
                java.util.regex.Pattern.compile(
                        "\"type\"\\s*:\\s*1\\s*,\\s*\"data\"\\s*:\\s*\"([^\"]+)\"");
        java.util.regex.Matcher matcher = pattern.matcher(json);
        while (matcher.find()) answers.add(matcher.group(1).trim());
        return answers.stream().distinct().sorted().toList();
    }

    public static boolean disjoint(Map<String, List<String>> answers) {
        var values = new ArrayList<>(answers.values());
        if (values.size() < 2) return false;
        var left = new java.util.HashSet<>(values.get(0));
        var right = new java.util.HashSet<>(values.get(1));
        left.retainAll(right);
        return left.isEmpty();
    }
}
