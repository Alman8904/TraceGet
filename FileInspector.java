import java.io.InputStream;
import java.net.InetAddress;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.Socket;
import javax.net.ssl.SSLSession;
import java.security.cert.X509Certificate;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.nio.file.Path;

public class FileInspector {

    private final HttpClient client;
    private final RequestOptions requestOptions;
    private final boolean allowPrivate;

    public FileInspector(HttpClient client, RequestOptions requestOptions) {
        this(client, requestOptions, false);
    }

    public FileInspector(HttpClient client, RequestOptions requestOptions,
                         boolean allowPrivate) {
        this.client = client;
        this.requestOptions = requestOptions;
        this.allowPrivate = allowPrivate;
    }

    public Inspection inspect(String link) throws Exception {
        URI current = URI.create(link);
        List<RedirectHop> hops = new ArrayList<>();

        for (int hopIndex = 0; hopIndex < 10; hopIndex++) {
            validateDestination(current);

            HttpRequest.Builder builder = HttpRequest.newBuilder(current)
                    .header("Range", "bytes=0-0")
                    .GET();
            requestOptions.apply(builder);

            long started = System.nanoTime();
            HttpResponse<InputStream> response = client.send(
                    builder.build(),
                    HttpResponse.BodyHandlers.ofInputStream()
            );
            long durationMs = (System.nanoTime() - started) / 1_000_000L;

            Map<String, String> headers = new LinkedHashMap<>();
            response.headers().map().forEach((name, values) ->
                    headers.put(name, String.join(", ", values)));

            String resolvedIp = resolveIp(current);
            hops.add(new RedirectHop(
                    current.toString(),
                    response.statusCode(),
                    headers,
                    resolvedIp,
                    durationMs
            ));

            int status = response.statusCode();
            try (InputStream ignored = response.body()) {
                if (isRedirect(status)) {
                    Optional<String> location = response.headers().firstValue("Location");
                    if (location.isEmpty()) {
                        throw new IllegalArgumentException(
                                "Redirect response " + status + " has no Location header");
                    }
                    URI next = current.resolve(location.get());
                    if ("https".equalsIgnoreCase(current.getScheme())
                            && "http".equalsIgnoreCase(next.getScheme())) {
                        throw new SecurityException(
                                "Blocked HTTPS to HTTP redirect: " + next);
                    }
                    current = next;
                    continue;
                }

                long contentLength = response.headers()
                        .firstValueAsLong("Content-Length")
                        .orElse(-1);
                String contentRange = response.headers()
                        .firstValue("Content-Range")
                        .orElse("");
                long fileSize = parseTotalSize(contentRange, contentLength, status);
                boolean supportsRanges = status == 206
                        && contentRange.matches("bytes 0-0/\\d+");
                return new Inspection(
                        response.uri(),
                        status,
                        response.headers().firstValue("Content-Type"),
                        contentLength,
                        fileSize,
                        supportsRanges,
                        List.copyOf(hops),
                        collectNetworkInfo(current, response, durationMs)
                );
            }
        }

        throw new IllegalArgumentException("Too many redirects (maximum 10 hops)");
    }

    public MagicCheck.Analysis analyzeDownloadedFile(
            Path file, String filename, String contentType
    ) throws Exception {
        return MagicCheck.analyze(file, filename, contentType);
    }

    private static boolean isRedirect(int status) {
        return status == 301 || status == 302 || status == 303
                || status == 307 || status == 308;
    }

    private NetworkInfo collectNetworkInfo(
            URI finalUri, HttpResponse<InputStream> response, long totalMs
    ) throws Exception {
        String host = finalUri.getHost();
        Map<String, List<String>> dnsAnswers = new LinkedHashMap<>();

        long dnsStart = System.nanoTime();
        List<String> systemAnswers = new ArrayList<>();
        if (host != null) {
            for (InetAddress address : InetAddress.getAllByName(host)) {
                systemAnswers.add(address.getHostAddress());
            }
        }
        long dnsLookupMs = (System.nanoTime() - dnsStart) / 1_000_000L;
        dnsAnswers.put("system", systemAnswers.stream().distinct().sorted().toList());

        dnsAnswers.put("cloudflare", queryDnsJson(
                "https://cloudflare-dns.com/dns-query?name="
                        + java.net.URLEncoder.encode(host, java.nio.charset.StandardCharsets.UTF_8)
                        + "&type=A",
                true));
        dnsAnswers.put("google", queryDnsJson(
                "https://dns.google/resolve?name="
                        + java.net.URLEncoder.encode(host, java.nio.charset.StandardCharsets.UTF_8)
                        + "&type=A",
                false));

        boolean dnsDisagree = false;
        var systemSet = new java.util.HashSet<>(dnsAnswers.get("system"));
        var cloudflareSet = new java.util.HashSet<>(dnsAnswers.get("cloudflare"));
        var googleSet = new java.util.HashSet<>(dnsAnswers.get("google"));
        var common = new java.util.HashSet<>(systemSet);
        common.retainAll(cloudflareSet);
        common.retainAll(googleSet);
        dnsDisagree = !systemSet.isEmpty() && !cloudflareSet.isEmpty()
                && !googleSet.isEmpty() && common.isEmpty();

        Map<String, String> finalHeaders = new LinkedHashMap<>();
        response.headers().map().forEach((name, values) ->
                finalHeaders.put(name, String.join(", ", values)));
        String serverHeader = response.headers().firstValue("Server").orElse(null);
        List<String> missing = new ArrayList<>();
        for (String name : List.of(
                "Strict-Transport-Security",
                "X-Content-Type-Options",
                "Content-Security-Policy")) {
            if (response.headers().firstValue(name).isEmpty()) missing.add(name);
        }

        long connectMs = -1;
        try (Socket socket = new Socket()) {
            long connectStart = System.nanoTime();
            socket.connect(new java.net.InetSocketAddress(
                    host,
                    finalUri.getPort() > 0 ? finalUri.getPort()
                            : ("https".equalsIgnoreCase(finalUri.getScheme()) ? 443 : 80)),
                    10000);
            connectMs = (System.nanoTime() - connectStart) / 1_000_000L;
        } catch (Exception ignored) {
        }

        NetworkInfo.TlsInfo tls = null;
        if ("https".equalsIgnoreCase(finalUri.getScheme())) {
            Optional<SSLSession> sslSession = response.sslSession();
            if (sslSession.isPresent()) {
                SSLSession session = sslSession.get();
                var chain = session.getPeerCertificates();
                List<NetworkInfo.CertificateInfo> certificates = new ArrayList<>();
                for (int i = 0; i < chain.length; i++) {
                    if (chain[i] instanceof X509Certificate certificate) {
                        certificates.add(NetworkInfo.certificateInfo(certificate, i == 0));
                    }
                }
                tls = new NetworkInfo.TlsInfo(
                        session.getProtocol(),
                        session.getCipherSuite(),
                        List.copyOf(certificates));
            }
        }

        String reverseDns = "";
        try {
            reverseDns = InetAddress.getByName(
                    InetAddress.getByName(host).getHostAddress())
                    .getCanonicalHostName();
        } catch (Exception ignored) {
        }

        return new NetworkInfo(
                dnsAnswers,
                dnsDisagree,
                tls,
                null,
                finalHeaders,
                serverHeader,
                List.copyOf(missing),
                new NetworkInfo.Timing(dnsLookupMs, connectMs,
                        totalMs),
                reverseDns);
    }

    private List<String> queryDnsJson(String url, boolean cloudflare) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(url)).GET();
        if (cloudflare) builder.header("Accept", "application/dns-json");
        HttpResponse<String> response = client.send(
                builder.build(), HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() != 200) return List.of();
        return NetworkInfo.parseDnsAnswers(response.body());
    }

    private void validateDestination(URI uri) throws Exception {
        if (!"http".equalsIgnoreCase(uri.getScheme())
                && !"https".equalsIgnoreCase(uri.getScheme())) {
            throw new IllegalArgumentException("Unsupported URL scheme: " + uri);
        }
        if (allowPrivate) return;
        for (InetAddress address : InetAddress.getAllByName(uri.getHost())) {
            if (isBlockedAddress(address)) {
                throw new SecurityException(
                        "Blocked private, loopback, or link-local address: "
                                + address.getHostAddress());
            }
        }
    }

    private String resolveIp(URI uri) throws Exception {
        return InetAddress.getByName(uri.getHost()).getHostAddress();
    }

    private static boolean isBlockedAddress(InetAddress address) {
        if (address.isLoopbackAddress() || address.isLinkLocalAddress()
                || address.isSiteLocalAddress()) {
            return true;
        }
        if (address.isAnyLocalAddress()) return true;
        if (address instanceof Inet4Address) {
            byte[] bytes = address.getAddress();
            int a = bytes[0] & 0xff;
            int b = bytes[1] & 0xff;
            return a == 0
                    || a == 10
                    || (a == 100 && b >= 64 && b <= 127)
                    || (a == 127)
                    || (a == 169 && b == 254)
                    || (a == 172 && b >= 16 && b <= 31)
                    || (a == 192 && b == 168);
        }
        if (address instanceof Inet6Address inet6) {
            byte[] bytes = inet6.getAddress();
            int first = bytes[0] & 0xff;
            return (first & 0xfe) == 0xfc
                    || (first == 0xfe && (bytes[1] & 0xc0) == 0x80);
        }
        return false;
    }

    private static long parseTotalSize(
            String contentRange, long contentLength, int statusCode
    ) {
        if (statusCode == 206 && contentRange.matches("bytes 0-0/\\d+")) {
            return Long.parseLong(contentRange.substring(contentRange.lastIndexOf('/') + 1));
        }
        return statusCode == 200 ? contentLength : -1;
    }

    public record Inspection(
            URI finalUri,
            int statusCode,
            Optional<String> contentType,
            long contentLength,
            long fileSize,
            boolean supportsRanges,
            List<RedirectHop> hops,
            NetworkInfo networkInfo
    ) {
    }
}
