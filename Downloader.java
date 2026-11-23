import java.nio.file.Path;
import java.net.http.HttpClient;

public class Downloader {

    private final FileInspector fileInspector;
    private final ParallelDownloader parallelDownloader;
    private final SequentialDownloader sequentialDownloader;

    public Downloader(HttpClient client, RequestOptions requestOptions) {
        this(client, requestOptions, false);
    }

    public Downloader(HttpClient client, RequestOptions requestOptions,
                      boolean allowPrivate) {
        fileInspector = new FileInspector(client, requestOptions, allowPrivate);
        parallelDownloader = new ParallelDownloader(client, requestOptions);
        sequentialDownloader = new SequentialDownloader(client, requestOptions);
    }

    public FileInspector.Inspection download(String link, Path destination) throws Exception {
        FileInspector.Inspection inspection = fileInspector.inspect(link);
        String finalLink = inspection.finalUri().toString();
        long fileSize = inspection.fileSize();
        boolean supportsRanges = inspection.supportsRanges();

        System.out.println("Final URL: " + finalLink);
        System.out.println("Status code: " + inspection.statusCode());
        System.out.println("Content-Type: "
                + inspection.contentType().orElse("(unknown)"));
        System.out.println("Content-Length: " + inspection.contentLength());
        System.out.println("File size: " + fileSize);
        System.out.println("Supports ranges: " + supportsRanges);

        if (supportsRanges && fileSize > 0) {
            System.out.println("Using parallel downloader");
            parallelDownloader.download(finalLink, fileSize, destination);
        } else {
            System.out.println("Using sequential downloader");
            sequentialDownloader.download(finalLink, destination);
        }
        return inspection;
    }
}