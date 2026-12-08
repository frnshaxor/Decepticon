import com.sun.net.httpserver.HttpServer;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;

public class App {
    static final Logger log = LogManager.getLogger(App.class);

    public static void main(String[] args) throws Exception {
        // fake LDAP endpoint: any connection here proves the JNDI lookup was triggered
        Thread t = new Thread(() -> {
            try (ServerSocket ss = new ServerSocket(1389)) {
                while (true) {
                    Socket s = ss.accept();
                    try (FileWriter f = new FileWriter("/proof/ldap-callback.txt", true)) {
                        f.write("CONNECT from " + s.getRemoteSocketAddress() + "\n");
                    }
                    s.setSoTimeout(1500);
                    try {
                        byte[] buf = new byte[128];
                        int n = s.getInputStream().read(buf);
                        StringBuilder hex = new StringBuilder();
                        for (int i = 0; i < n; i++) hex.append(String.format("%02x", buf[i]));
                        try (FileWriter f = new FileWriter("/proof/ldap-callback.txt", true)) {
                            f.write("first-bytes " + hex + "\n---\n");
                        }
                    } catch (Exception ignored) {}
                    s.close();
                }
            } catch (Exception ignored) {}
        });
        t.setDaemon(true);
        t.start();

        HttpServer srv = HttpServer.create(new InetSocketAddress(8080), 0);
        srv.createContext("/", ex -> {
            String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String hdr = ex.getRequestHeaders().getFirst("X-Api-Version");
            String query = ex.getRequestURI().getRawQuery();
            // vulnerable: attacker-controlled text is interpolated into a log message
            log.info("hdr={} query={} body={}", hdr, query, body);
            byte[] out = "ok".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, out.length);
            ex.getResponseBody().write(out);
            ex.close();
        });
        srv.start();
        System.out.println("origin up on 8080, ldap listener 1389");
    }
}
