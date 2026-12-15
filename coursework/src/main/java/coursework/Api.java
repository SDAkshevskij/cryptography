package coursework;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.*;
import java.net.http.HttpRequest.BodyPublishers;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

import static java.nio.charset.StandardCharsets.UTF_8;

final class Api {
    private final HttpClient http = HttpClient.newHttpClient();
    private final URI server;
    private String token;

    Api(int port) {
        server = URI.create("http://127.0.0.1:" + port);
    }

    private static String encode(String text) {
        return URLEncoder.encode(text, UTF_8).replace("+", "%20");
    }

    private CompletableFuture<String> send(String method, String path, HttpRequest.BodyPublisher body,
                                           Path download) {
        var request = HttpRequest.newBuilder(server.resolve(path))
                .timeout(Duration.ofMinutes(10)).method(method, body);
        if (token != null) request.header("Authorization", "Bearer " + token);
        return http.sendAsync(request.build(), HttpResponse.BodyHandlers.ofInputStream())
                .thenApplyAsync(response -> {
                    try (var input = response.body()) {
                        if (response.statusCode() >= 400) throw new IOException(new String(input.readAllBytes(), UTF_8));
                        if (download == null) return new String(input.readAllBytes(), UTF_8);
                        Files.copy(input, download);
                        return "Файл скачан";
                    } catch (IOException e) {
                        throw new CompletionException(e);
                    }
                });
    }

    CompletableFuture<String> register(String login, String password) {
        return send("POST", "/register?" + encode(login), BodyPublishers.ofString(password), null);
    }

    CompletableFuture<String> login(String login, String password) {
        return send("POST", "/login?" + encode(login), BodyPublishers.ofString(password), null)
                .thenApply(value -> {
                    token = value;
                    return "Вход выполнен";
                });
    }

    CompletableFuture<String> logout() {
        return send("POST", "/logout", BodyPublishers.noBody(), null)
                .whenComplete((message, error) -> token = null);
    }

    CompletableFuture<String> list() {
        return send("GET", "/files", BodyPublishers.noBody(), null);
    }

    CompletableFuture<String> delete(String name) {
        return send("DELETE", "/files/" + encode(name), BodyPublishers.noBody(), null);
    }

    CompletableFuture<String> transfer(String name, Path local, FileCrypto algorithm, String key, boolean download) {
        String path = "/files/" + encode(name);
        try {
            Path dir = Files.createTempDirectory("transfer");
            Path encrypted = dir.resolve("encrypted");
            CompletableFuture<String> operation;
            if (download) {
                operation = send("GET", path, BodyPublishers.noBody(), encrypted).thenApplyAsync(message -> {
                    algorithm.transform(encrypted, local, key, true);
                    return "Сохранено в " + local;
                });
            } else {
                operation = CompletableFuture.runAsync(() -> algorithm.transform(local, encrypted, key, false))
                        .thenCompose(done -> {
                            try {
                                return send("PUT", path, BodyPublishers.ofFile(encrypted), null);
                            } catch (IOException e) {
                                return CompletableFuture.failedFuture(e);
                            }
                        });
            }
            return operation.whenComplete((message, error) -> {
                try {
                    Files.deleteIfExists(encrypted);
                    Files.delete(dir);
                } catch (IOException e) {
                    throw new CompletionException(e);
                }
            });
        } catch (IOException e) {
            return CompletableFuture.failedFuture(e);
        }
    }
}
