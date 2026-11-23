import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

public record RedirectHop(
        String url,
        int status,
        Map<String, String> responseHeaders,
        String resolvedIp,
        long durationMs
) {
    public RedirectHop {
        Map<String, String> copy = new LinkedHashMap<>();
        responseHeaders.forEach((key, value) -> copy.put(key, value));
        responseHeaders = Collections.unmodifiableMap(copy);
    }
}
