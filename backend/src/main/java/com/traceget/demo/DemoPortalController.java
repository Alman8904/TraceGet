package com.traceget.demo;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.context.annotation.Profile;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.nio.charset.StandardCharsets;
import java.util.Map;

@RestController
@RequestMapping("/demo/{mode}")
@Profile("dev")
public class DemoPortalController {
    private static final Map<Integer, DemoDocument> DOCUMENTS = Map.of(
            101, new DemoDocument("student-a", "Student A synthetic transcript"),
            102, new DemoDocument("student-b", "Student B synthetic transcript"),
            201, new DemoDocument("employee", "Employee synthetic payroll statement"),
            301, new DemoDocument("administrator", "Administrator synthetic audit report"));
    private static final Map<String, String> TOKEN_OWNERS = Map.of(
            "student-a-demo-token", "student-a",
            "student-b-demo-token", "student-b",
            "employee-demo-token", "employee",
            "admin-demo-token", "administrator");

    @GetMapping("/files/{documentId}")
    public ResponseEntity<byte[]> file(@PathVariable String mode,
                                       @PathVariable int documentId,
                                       HttpServletRequest request) {
        requireLoopback(request);
        boolean vulnerable = mode.equalsIgnoreCase("vulnerable");
        if (!vulnerable && !mode.equalsIgnoreCase("secure")) {
            return ResponseEntity.notFound().build();
        }
        DemoDocument document = DOCUMENTS.get(documentId);
        if (document == null) return ResponseEntity.notFound().build();
        String identity = authenticatedIdentity(request);
        if (!vulnerable && (identity == null
                || (!identity.equals(document.owner())
                    && !identity.equals("administrator")))) {
            return ResponseEntity.status(identity == null
                    ? HttpStatus.UNAUTHORIZED : HttpStatus.FORBIDDEN).build();
        }
        byte[] content = ("TRACEGET SYNTHETIC DOCUMENT\n" + document.contents()
                + "\nDocument ID: " + documentId + "\n")
                .getBytes(StandardCharsets.UTF_8);
        HttpHeaders headers = fileHeaders(vulnerable, content.length);
        if (request.getMethod().equalsIgnoreCase("HEAD")) {
            return ResponseEntity.ok().headers(headers).build();
        }
        String range = request.getHeader("Range");
        if (range != null && range.startsWith("bytes=")) {
            int end = Math.min(content.length - 1, 63);
            byte[] partial = java.util.Arrays.copyOfRange(content, 0, end + 1);
            headers.setContentLength(partial.length);
            headers.set(HttpHeaders.CONTENT_RANGE,
                    "bytes 0-" + end + "/" + content.length);
            headers.set(HttpHeaders.ACCEPT_RANGES, "bytes");
            return ResponseEntity.status(HttpStatus.PARTIAL_CONTENT)
                    .headers(headers).body(partial);
        }
        headers.set(HttpHeaders.ACCEPT_RANGES, "bytes");
        return ResponseEntity.ok().headers(headers).body(content);
    }

    @GetMapping("/redirect")
    public ResponseEntity<Void> redirect(@PathVariable String mode,
                                         HttpServletRequest request) {
        requireLoopback(request);
        if (mode.equalsIgnoreCase("vulnerable")) {
            return ResponseEntity.status(HttpStatus.FOUND)
                    .header(HttpHeaders.LOCATION,
                            "https://example.invalid/collect?session=synthetic-demo")
                    .build();
        }
        if (!mode.equalsIgnoreCase("secure")) return ResponseEntity.notFound().build();
        return ResponseEntity.status(HttpStatus.FOUND)
                .header(HttpHeaders.LOCATION, "/demo/secure/files/101")
                .build();
    }

    @GetMapping("/share/expired-demo-link")
    public ResponseEntity<byte[]> expiredShare(@PathVariable String mode,
                                               HttpServletRequest request) {
        requireLoopback(request);
        if (mode.equalsIgnoreCase("vulnerable")) {
            byte[] body = "Expired synthetic sharing link still grants access."
                    .getBytes(StandardCharsets.UTF_8);
            return ResponseEntity.ok().headers(fileHeaders(true, body.length)).body(body);
        }
        if (!mode.equalsIgnoreCase("secure")) return ResponseEntity.notFound().build();
        return ResponseEntity.status(HttpStatus.GONE)
                .cacheControl(org.springframework.http.CacheControl.noStore()).build();
    }

    private static HttpHeaders fileHeaders(boolean vulnerable, int length) {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_PDF);
        headers.setContentLength(length);
        if (vulnerable) {
            headers.set(HttpHeaders.CACHE_CONTROL, "public, max-age=3600");
            headers.set(HttpHeaders.CONTENT_DISPOSITION, "inline");
            headers.set("Server", "TraceGet-Demo/1.0");
            headers.set("X-Powered-By", "DemoPortal");
        } else {
            headers.setCacheControl("private, no-store");
            headers.set(HttpHeaders.CONTENT_DISPOSITION,
                    "attachment; filename=\"synthetic-document.pdf\"");
            headers.set("X-Content-Type-Options", "nosniff");
        }
        return headers;
    }

    private static String authenticatedIdentity(HttpServletRequest request) {
        String authorization = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (authorization == null || !authorization.startsWith("Bearer ")) return null;
        return TOKEN_OWNERS.get(authorization.substring("Bearer ".length()));
    }

    private static void requireLoopback(HttpServletRequest request) {
        try {
            if (request.getRemoteAddr() == null
                    || !java.net.InetAddress.getByName(request.getRemoteAddr())
                    .isLoopbackAddress()) {
                throw new SecurityException("The demonstration portal is loopback-only");
            }
        } catch (java.net.UnknownHostException exception) {
            throw new SecurityException("The demonstration portal is loopback-only");
        }
    }

    private record DemoDocument(String owner, String contents) {
    }
}
