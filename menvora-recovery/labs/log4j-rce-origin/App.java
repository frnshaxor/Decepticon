import com.sun.net.httpserver.HttpServer;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

public class App {
    static final Logger log = LogManager.getLogger(App.class);

    public static void main(String[] args) throws Exception {
        HttpServer srv = HttpServer.create(new InetSocketAddress(8080), 0);
        srv.createContext("/", ex -> {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String hdr = ex.getRequestHeaders().getFirst("X-Api-Version");
            String query = ex.getRequestURI().getRawQuery();
            log.info("hdr={} query={} body={}", hdr, query, body);
            byte[] out = "ok".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, out.length);
            ex.getResponseBody().write(out);
            ex.close();
        });
        srv.start();
        System.out.println("origin up on 8080");
    }
}
