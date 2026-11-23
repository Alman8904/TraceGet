import java.net.http.HttpRequest;
import java.util.LinkedHashMap;
import java.util.Map;

public record RequestOptions(
        String referer,
        String cookie,
        Map<String, String> headers
) {
    public RequestOptions {
        headers = Map.copyOf(new LinkedHashMap<>(headers));
    }

    public void apply(HttpRequest.Builder builder) {
        builder.setHeader("User-Agent",
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                        + "(KHTML, like Gecko) Chrome/131.0 Safari/537.36");
        if (referer != null) {
            builder.setHeader("Referer", referer);
        }
        if (cookie != null) {
            builder.setHeader("Cookie", cookie);
        }
        headers.forEach(builder::setHeader);
    }
}
