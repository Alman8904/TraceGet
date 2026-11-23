import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Random;

public class Server {
    private static final byte[] GOOD_PDF = (
            "%PDF-1.4\n" +
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n" +
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n" +
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] " +
            "/Contents 4 0 R /Resources << >> >>\nendobj\n" +
            "4 0 obj\n<< /Length 44 >>\nstream\n" +
            "BT /F1 12 Tf 72 720 Td (TraceGet demo PDF) Tj ET\n" +
            "endstream\nendobj\n" +
            "xref\n0 5\n0000000000 65535 f \n0000000009 00000 n \n" +
            "000000058 00000 n \n000000116 00000 n \n000000198 00000 n \n" +
            "trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n254\n%%EOF\n")
            .getBytes(StandardCharsets.US_ASCII);

    private static final byte[] FAKE_PDF =
            ("MZ" +
             "This is a harmless demo payload that mimics an executable header.")
                    .getBytes(StandardCharsets.US_ASCII);

    private static final byte[] EICAR =
            "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
                    .getBytes(StandardCharsets.US_ASCII);

    private static final SecureRandom RANDOM = new SecureRandom();

    public static void main(String[] args) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress(8080), 0);

        server.createContext("/good.pdf",
                exchange -> send(exchange, 200, "application/pdf",
                        GOOD_PDF, "inline; filename=\"good.pdf\""));
        server.createContext("/fake.pdf",
                exchange -> send(exchange, 200, "application/pdf",
                        FAKE_PDF, "inline; filename=\"fake.pdf\""));
        server.createContext("/cloak.bin", Server::serveCloak);
        server.createContext("/chain1",
                exchange -> redirect(exchange, "/chain2"));
        server.createContext("/chain2",
                exchange -> redirect(exchange, "/chain3"));
        server.createContext("/chain3",
                exchange -> redirect(exchange, "/good.pdf"));
        server.createContext("/eicar.txt",
                exchange -> send(exchange, 200, "text/plain",
                        EICAR, "inline; filename=\"eicar.txt\""));
        server.createContext("/slash",
                exchange -> send(exchange, 200, "application/x-sh",
                        "#!/bin/sh\necho demo\n".getBytes(StandardCharsets.US_ASCII),
                        "attachment; filename=\"../../evil.sh\""));
        server.createContext("/range-flaky.bin", Server::serveRangeFlaky);

        server.createContext("/", exchange ->
                send(exchange, 404, "text/plain",
                        "Not found\n".getBytes(StandardCharsets.US_ASCII), null));

        server.setExecutor(null);
        server.start();
        System.out.println("Demo server listening on http://127.0.0.1:8080");
    }

    private static void serveCloak(HttpExchange exchange) throws IOException {
        String userAgent = header(exchange, "User-Agent");
        byte[] body;

        if (userAgent == null
                || userAgent.isBlank()
                || userAgent.toLowerCase().contains("curl")) {
            body = "Harmless text response for curl or an empty User-Agent.\n"
                    .getBytes(StandardCharsets.US_ASCII);
        } else {
            body = new byte[1024];
            RANDOM.nextBytes(body);
        }

        send(exchange, 200, "application/octet-stream", body,
                "attachment; filename=\"cloak.bin\"");
    }

    private static void serveRangeFlaky(HttpExchange exchange) throws IOException {
        byte[] full = new byte[1024 * 1024];
        Random random = new Random(
                (System.nanoTime() + exchange.hashCode()) ^ RANDOM.nextLong());
        random.nextBytes(full);

        String range = header(exchange, "Range");
        if (range == null || !range.toLowerCase().startsWith("bytes=")) {
            send(exchange, 200, "application/octet-stream", full,
                    "attachment; filename=\"range-flaky.bin\"");
            return;
        }

        String spec = range.substring(range.indexOf('=') + 1).trim();
        String[] bounds = spec.split("-", 2);
        try {
            int start = Integer.parseInt(bounds[0]);
            int end = bounds.length > 1 && !bounds[1].isEmpty()
                    ? Integer.parseInt(bounds[1])
                    : full.length - 1;
            start = Math.max(0, start);
            end = Math.min(full.length - 1, end);
            if (start > end) {
                sendRangeError(exchange);
                return;
            }

            byte[] bytes = new byte[end - start + 1];
            System.arraycopy(full, start, bytes, 0, bytes.length);
            Headers headers = exchange.getResponseHeaders();
            headers.set("Accept-Ranges", "bytes");
            headers.set("Content-Range", "bytes " + start + "-" + end + "/" + full.length);
            headers.set("Content-Type", "application/octet-stream");
            exchange.sendResponseHeaders(206, bytes.length);
            try (OutputStream output = exchange.getResponseBody()) {
                output.write(bytes);
            }
        } catch (NumberFormatException | IndexOutOfBoundsException e) {
            sendRangeError(exchange);
        }
    }

    private static void sendRangeError(HttpExchange exchange) throws IOException {
        byte[] body = "Invalid range\n".getBytes(StandardCharsets.US_ASCII);
        Headers headers = exchange.getResponseHeaders();
        headers.set("Content-Type", "text/plain");
        headers.set("Content-Range", "bytes */1048576");
        exchange.sendResponseHeaders(416, body.length);
        try (OutputStream output = exchange.getResponseBody()) {
            output.write(body);
        }
    }

    private static void redirect(HttpExchange exchange, String location)
            throws IOException {
        exchange.getResponseHeaders().set("Location", location);
        exchange.sendResponseHeaders(302, -1);
        exchange.close();
    }

    private static void send(
            HttpExchange exchange,
            int status,
            String contentType,
            byte[] body,
            String contentDisposition
    ) throws IOException {
        Headers headers = exchange.getResponseHeaders();
        headers.set("Content-Type", contentType);
        headers.set("Content-Length", Integer.toString(body.length));
        if (contentDisposition != null) {
            headers.set("Content-Disposition", contentDisposition);
        }
        exchange.sendResponseHeaders(status, body.length);
        try (OutputStream output = exchange.getResponseBody()) {
            output.write(body);
        }
    }

    private static String header(HttpExchange exchange, String name) {
        return exchange.getRequestHeaders()
                .getFirst(name);
    }
}
