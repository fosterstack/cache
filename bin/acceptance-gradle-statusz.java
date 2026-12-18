// bin/acceptance-gradle-statusz.java URL: prints the body of a GET, made with the Java that runs it (a source-file program).
// The post-quantum check reads /statusz with it: the runner's curl and openssl do not offer a hybrid key exchange.
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

public class StatuszProbe {
    public static void main(String[] args) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(args[0])).build();
        System.out.println(HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString()).body());
    }
}
