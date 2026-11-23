import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

public class SequentialDownloader {

    private final HttpClient client;
    private final RequestOptions requestOptions;

    public SequentialDownloader(HttpClient client, RequestOptions requestOptions) {
        this.client = client;
        this.requestOptions = requestOptions;
    }

    public void download(String link, Path destination) throws Exception {
        Files.createDirectories(destination.getParent());
        long resumeOffset = Files.exists(destination) ? Files.size(destination) : 0;
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(link)).GET();
        if (resumeOffset > 0) {
            builder.header("Range", "bytes=" + resumeOffset + "-");
        }
        requestOptions.apply(builder);

        HttpResponse<InputStream> response = client.send(
                builder.build(),
                HttpResponse.BodyHandlers.ofInputStream()
        );

        int status = response.statusCode();
        if (status != 200 && status != 206) {
            response.body().close();
            throw new RuntimeException(
                    "Download failed, status " + status
            );
        }
        boolean append = resumeOffset > 0 && status == 206;
        if (resumeOffset > 0 && !append) {
            resumeOffset = 0;
        }

        long total = response.headers().firstValueAsLong("Content-Length").orElse(-1);
        ProgressTracker progress = total > 0 ? new ProgressTracker(total, 1, total) : null;

        long startTime = System.nanoTime();
        long lastPrint = 0;
        long done = resumeOffset;

        String abortReason = null;
        boolean checked = false;
        try (InputStream input = response.body();
             OutputStream output = append
                     ? Files.newOutputStream(destination, StandardOpenOption.APPEND)
                     : Files.newOutputStream(destination,
                             StandardOpenOption.CREATE,
                             StandardOpenOption.TRUNCATE_EXISTING,
                             StandardOpenOption.WRITE)) {

            byte[] buffer = new byte[8192];
            int bytesRead;

            while ((bytesRead = input.read(buffer)) != -1) {
                if (!checked) {
                    checked = true;
                    abortReason = MagicCheck.check(destination.getFileName().toString(), buffer, bytesRead);
                    if (abortReason != null) break;
                }
                output.write(buffer, 0, bytesRead);
                done += bytesRead;

                if (progress != null) {
                    progress.add(0, bytesRead);
                }

                long now = System.nanoTime();
                if (now - lastPrint > 200_000_000L) {
                    lastPrint = now;
                    if (progress != null) {
                        progress.print();
                    } else {
                        printUnknownSize(done, startTime);
                    }
                }
            }
        }

        if (abortReason != null) {
            Files.deleteIfExists(destination);
            System.out.println("\nABORTED: " + abortReason);
            return;
        }

        if (progress != null) {
            progress.print();
        } else {
            printUnknownSize(done, startTime);
            System.out.println();
        }

        System.out.println("Sequential download complete: " + destination);
    }

    private void printUnknownSize(long done, long startTime) {
        double seconds = (System.nanoTime() - startTime) / 1_000_000_000.0;
        double speed = seconds > 0 ? done / seconds : 0;
        System.out.printf("\rDownloaded %.1f MB  %.1f MB/s   ", done / 1_048_576.0, speed / 1_048_576);
    }
}