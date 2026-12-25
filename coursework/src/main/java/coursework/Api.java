package coursework;

import javax.net.ssl.SSLParameters;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.*;
import java.net.http.HttpRequest.BodyPublishers;
import java.nio.file.*;
import java.time.Duration;
import java.util.Arrays;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

import static coursework.Account.HEX;
import static java.nio.charset.StandardCharsets.UTF_8;

final class Api {
    private final HttpClient http;
    private final URI server;
    private volatile String token;
    private volatile Account account;

    Api(int port, Path tls) throws Exception {
        var settings = new SSLParameters();
        settings.setProtocols(new String[]{"TLSv1.3"});
        http = HttpClient.newBuilder().sslContext(Tls.client(tls)).sslParameters(settings)
                .connectTimeout(Duration.ofSeconds(10)).build();
        server = URI.create("https://" + Tls.HOST + ":" + port);
    }

    private interface Task { String run() throws IOException, InterruptedException; }

    private CompletableFuture<String> async(Task task) {
        return CompletableFuture.supplyAsync(() -> {
            try {
                return task.run();
            } catch (IOException | InterruptedException e) {
                throw new CompletionException(e);
            }
        });
    }

    private static String encode(String text) {
        return URLEncoder.encode(text, UTF_8).replace("+", "%20");
    }

    private String send(String method, String path, HttpRequest.BodyPublisher body, Path file)
            throws IOException, InterruptedException {
        var request = HttpRequest.newBuilder(server.resolve(path))
                .timeout(Duration.ofMinutes(10)).method(method, body);
        if (token != null) request.header("Authorization", "Bearer " + token);
        var response = http.send(request.build(), HttpResponse.BodyHandlers.ofInputStream());
        try (var input = response.body()) {
            if (response.statusCode() != 200 && response.statusCode() != 201) {
                String error = new String(input.readNBytes(4096), UTF_8);
                if (response.statusCode() == 401 && error.equals("Войдите в систему")) clear();
                throw new IOException(error);
            }
            if (file == null) return new String(input.readAllBytes(), UTF_8);
            Files.copy(input, file);
            return "Файл скачан";
        }
    }

    private String post(String path, String login, String body) throws IOException, InterruptedException {
        return send("POST", path + "?" + encode(login), BodyPublishers.ofString(body), null);
    }

    CompletableFuture<String> register(String login, String password) {
        return async(() -> post("/register", login, Account.create(login, password, new DiffieHellman())));
    }

    CompletableFuture<String> login(String login, String password) {
        return async(() -> {
            byte[] salt = HEX.parseHex(post("/salt", login, ""));
            byte[] root = Account.derive(password, salt);
            try {
                String[] result = post("/login", login, Account.proof(root)).split("\n");
                if (result.length != 3) throw new IOException("Неверный ответ сервера");
                var user = new Account(login, salt, HEX.parseHex(result[1]), HEX.parseHex(result[2]));
                user.verify(root, false);
                account = user;
                token = result[0];
                return "Вход выполнен";
            } finally {
                Arrays.fill(root, (byte)0);
            }
        });
    }

    CompletableFuture<String> changePassword(String oldPassword, String newPassword) {
        return async(() -> {
            Account user = current();
            byte[] root = Account.derive(oldPassword, user.salt());
            try {
                var pair = user.verify(root, true);
                String record = Account.create(user.login(), newPassword, pair);
                String result = post("/password", user.login(), Account.proof(root) + "\n" + record);
                clear();
                return result;
            } finally {
                Arrays.fill(root, (byte)0);
            }
        });
    }

    private Account current() throws IOException {
        if (account == null) throw new IOException("Войдите в систему");
        return account;
    }

    private void clear() {
        token = null;
        account = null;
    }

    CompletableFuture<String> logout() {
        return async(() -> post("/logout", "", "")).whenComplete((message, error) -> clear());
    }

    CompletableFuture<String> list() {
        return async(() -> send("GET", "/files", BodyPublishers.noBody(), null));
    }

    CompletableFuture<String> delete(String name) {
        return async(() -> send("DELETE", "/files/" + encode(name), BodyPublishers.noBody(), null));
    }

    CompletableFuture<String> upload(String name, Path local, FileCrypto cipher, int bits) {
        return async(() -> {
            Account user = current();
            Path dir = Files.createTempDirectory("upload");
            Path file = dir.resolve("encrypted");
            try {
                cipher.encrypt(local, file, name, bits, user.publicKey());
                return send("PUT", "/files/" + encode(name), BodyPublishers.ofFile(file), null);
            } finally {
                Files.deleteIfExists(file);
                Files.delete(dir);
            }
        });
    }

    CompletableFuture<String> download(String name, Path local, String password) {
        return async(() -> {
            Account user = current();
            Path dir = Files.createTempDirectory("download");
            Path file = dir.resolve("encrypted");
            try {
                send("GET", "/files/" + encode(name), BodyPublishers.noBody(), file);
                byte[] root = Account.derive(password, user.salt());
                try {
                    FileCrypto.decrypt(file, local, name, user.verify(root, true));
                    return "Сохранено в " + local;
                } finally {
                    Arrays.fill(root, (byte)0);
                }
            } finally {
                Files.deleteIfExists(file);
                Files.delete(dir);
            }
        });
    }
}
