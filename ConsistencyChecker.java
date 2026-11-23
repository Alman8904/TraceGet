import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class ConsistencyChecker {
    private final HttpClient client;
    private final RequestOptions requestOptions;

    public ConsistencyChecker(HttpClient client, RequestOptions requestOptions) {
        this.client = client;
        this.requestOptions = requestOptions;
    }

    public Result check(String finalUrl, Path downloadedFile) throws Exception {
        List<IdentitySample> identities = new ArrayList<>();
        identities.add(fetchIdentity(
                finalUrl,
                "chrome",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                        + "AppleWebKit/537.36 (KHTML, like Gecko) "
                        + "Chrome/131.0.0.0 Safari/537.36",
                "en-US"));
        identities.add(fetchIdentity(
                finalUrl, "curl", "curl/8.5.0", null));
        identities.add(fetchIdentity(
                finalUrl, "empty_user_agent", "", null));
        identities.add(fetchIdentity(
                finalUrl, "java", null, null));

        boolean cloaking = identities.stream()
                .map(sample -> sample.sha256())
                .distinct().count() > 1;
        boolean typesDiffer = identities.stream()
                .map(IdentitySample::contentType)
                .distinct().count() > 1;
        cloaking = cloaking || typesDiffer;

        IdentitySample rangeOne = fetchIdentity(
                finalUrl, "range_1", null, null, 64 * 1024);
        Thread.sleep(2000);
        IdentitySample rangeTwo = fetchIdentity(
                finalUrl, "range_2", null, null, 64 * 1024);
        boolean rangeConsistent =
                rangeOne.status() == rangeTwo.status()
                        && rangeOne.sha256().equals(rangeTwo.sha256())
                        && rangeOne.contentType().equals(rangeTwo.contentType());

        boolean changed = false;
        if (downloadedFile != null && java.nio.file.Files.isRegularFile(downloadedFile)) {
            IdentitySample afterDownload = fetchIdentity(
                    finalUrl,
                    "post_download",
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                            + "AppleWebKit/537.36 (KHTML, like Gecko) "
                            + "Chrome/131.0.0.0 Safari/537.36",
                    "en-US",
                    1024 * 1024);
            changed = !afterDownload.sha256().equals(
                    sha256FilePrefix(downloadedFile, 1024 * 1024));
        }

        return new Result(
                List.copyOf(identities),
                cloaking,
                rangeConsistent,
                changed);
    }

    public Result skipped() {
        return new Result(List.of(), false, false, false, true);
    }

    private IdentitySample fetchIdentity(
            String finalUrl,
            String name,
            String userAgent,
            String acceptLanguage
    ) throws Exception {
        return fetchIdentity(finalUrl, name, userAgent, acceptLanguage, 1024 * 1024);
    }

    private IdentitySample fetchIdentity(
            String finalUrl,
            String name,
            String userAgent,
            String acceptLanguage,
            int bytesRequested
    ) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(finalUrl)).GET();
        builder.header("Range", "bytes=0-" + (bytesRequested - 1));
        if (userAgent != null && !userAgent.isEmpty()) {
            builder.header("User-Agent", userAgent);
        }
        if (acceptLanguage != null) builder.header("Accept-Language", acceptLanguage);
        if (requestOptions.referer() != null) {
            builder.header("Referer", requestOptions.referer());
        }
        if (requestOptions.cookie() != null) {
            builder.header("Cookie", requestOptions.cookie());
        }
        requestOptions.headers().forEach(builder::setHeader);

        HttpResponse<InputStream> response = client.send(
                builder.build(), HttpResponse.BodyHandlers.ofInputStream());
        String contentType = response.headers().firstValue("Content-Type").orElse("");
        String contentLength = response.headers().firstValue("Content-Length").orElse("");

        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (InputStream input = response.body()) {
            byte[] buffer = new byte[8192];
            int bytesRead;
            int received = 0;
            while ((bytesRead = input.read(buffer)) != -1
                    && received < bytesRequested) {
                int use = Math.min(bytesRead, bytesRequested - received);
                digest.update(buffer, 0, use);
                received += use;
            }
        }
        return new IdentitySample(
                name,
                response.statusCode(),
                contentType,
                contentLength,
                hashHex(digest.digest()));
    }

    private static String sha256FilePrefix(Path path, int limit) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (FileChannel channel = FileChannel.open(path, StandardOpenOption.READ)) {
            ByteBuffer buffer = ByteBuffer.allocate(8192);
            long position = 0;
            while (position < limit) {
                buffer.clear();
                int remaining = (int) Math.min(buffer.capacity(), limit - position);
                buffer.limit(remaining);
                int count = channel.read(buffer, position);
                if (count < 0) break;
                if (count == 0) continue;
                buffer.flip();
                digest.update(buffer);
                position += count;
            }
        }
        return hashHex(digest.digest());
    }

    private static String hashHex(byte[] bytes) {
        StringBuilder out = new StringBuilder();
        for (byte value : bytes) {
            out.append(String.format("%02x", value & 0xff));
        }
        return out.toString();
    }

    public record IdentitySample(
            String name,
            int status,
            String contentType,
            String contentLength,
            String sha256
    ) {}

    public record Result(
            List<IdentitySample> identities,
            boolean cloakingSuspected,
            boolean rangeConsistent,
            boolean changedDuringDownload,
            boolean skipped
    ) {
        public Result(List<IdentitySample> identities,
                      boolean cloakingSuspected,
                      boolean rangeConsistent,
                      boolean changedDuringDownload) {
            this(identities, cloakingSuspected, rangeConsistent,
                    changedDuringDownload, false);
        }
    }
}
