package coursework;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;

import static java.nio.charset.StandardCharsets.UTF_8;

public final class Server {
    private static final SecureRandom RANDOM = new SecureRandom();
    private final Map<String, Path> sessions = new ConcurrentHashMap<>();
    private final Path data;

    Server(Path data) throws IOException {
        this.data = Files.createDirectories(data);
    }

    public static void main(String[] args) throws IOException {
        int port = args.length == 0 ? 8080 : Integer.parseInt(args[0]);
        Server storage = new Server(Path.of("data"));
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 0);
        server.createContext("/", storage::handle);
        server.setExecutor(Executors.newFixedThreadPool(8));
        server.start();
        System.out.println("Сервер запущен на http://127.0.0.1:" + server.getAddress().getPort());
    }

    void handle(HttpExchange request) {
        try {
            String path = request.getRequestURI().getPath();
            String method = request.getRequestMethod();
            if (method.equals("POST") && (path.equals("/register") || path.equals("/login"))) {
                account(request, path.equals("/register"));
                return;
            }

            String auth = request.getRequestHeaders().getFirst("Authorization");
            Path folder = auth == null ? null : sessions.get(auth);
            if (folder == null) {
                reply(request, 401, "Войдите в систему");
            } else if (method.equals("POST") && path.equals("/logout")) {
                sessions.remove(auth);
                reply(request, 200, "Сеанс завершён");
            } else if (method.equals("GET") && path.equals("/files")) {
                StringBuilder list = new StringBuilder();
                try (var files = Files.list(folder)) {
                    for (Path file : files.sorted().toList()) {
                        if (Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS))
                            list.append('/').append(file.getFileName()).append('\t').append(Files.size(file)).append('\n');
                    }
                }
                reply(request, 200, list.toString());
            } else if (path.startsWith("/files/")) {
                file(request, folder, path.substring(7));
            } else {
                reply(request, 404, "Неизвестный запрос");
            }
        } catch (FileAlreadyExistsException e) {
            error(request, 409, "Такой логин или файл уже существует");
        } catch (NoSuchFileException e) {
            error(request, 404, "Файл не найден");
        } catch (Exception e) {
            error(request, 500, "Ошибка обработки запроса");
        } finally {
            request.close();
        }
    }

    private void account(HttpExchange request, boolean register) throws Exception {
        String login = request.getRequestURI().getQuery();
        byte[] password = request.getRequestBody().readNBytes(1025);
        if (login == null || !login.matches("[\\p{L}0-9_-]{1,48}") ||
                password.length > 1024 || new String(password, UTF_8).isBlank()) {
            reply(request, 400, "Логин — 1–48 букв, цифр, _ или -. Пароль — от 1 до 1024 байт");
            return;
        }
        Path credentials = data.resolve(login + ".auth");
        if (register) {
            byte[] salt = randomBytes(16);
            String record = HexFormat.of().formatHex(salt) + "\n" +
                    HexFormat.of().formatHex(hash(password, salt));
            Path temp = Files.createTempFile(data, "account", ".tmp");
            try {
                Files.writeString(temp, record);
                publish(temp, credentials);
            } finally {
                Files.deleteIfExists(temp);
            }
            reply(request, 201, "Регистрация завершена");
            return;
        }

        if (Files.exists(credentials)) {
            var lines = Files.readAllLines(credentials);
            byte[] salt = HexFormat.of().parseHex(lines.get(0));
            byte[] expected = HexFormat.of().parseHex(lines.get(1));
            if (MessageDigest.isEqual(expected, hash(password, salt))) {
                String token = HexFormat.of().formatHex(randomBytes(32));
                sessions.put("Bearer " + token, Files.createDirectories(data.resolve(login)));
                reply(request, 200, token);
                return;
            }
        }
        reply(request, 401, "Неверный логин или пароль");
    }

    private static byte[] hash(byte[] password, byte[] salt) throws Exception {
        var spec = new PBEKeySpec(new String(password, UTF_8).toCharArray(), salt, 600_000, 256);
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
    }

    private static byte[] randomBytes(int count) {
        byte[] bytes = new byte[count];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    private void file(HttpExchange request, Path folder, String name) throws IOException {
        if (name.isBlank() || name.equals(".") || name.equals("..") ||
                name.matches("(?s).*[\\\\/:\\p{Cntrl}].*") || name.getBytes(UTF_8).length > 255) {
            reply(request, 400, "Недопустимое имя файла");
            return;
        }
        Path target = folder.resolve(name);
        if (Files.isSymbolicLink(target)) {
            reply(request, 400, "Ссылки запрещены");
            return;
        }
        switch (request.getRequestMethod()) {
            case "PUT" -> {
                Path temp = Files.createTempFile(data, "upload", ".tmp");
                try {
                    Files.copy(request.getRequestBody(), temp, StandardCopyOption.REPLACE_EXISTING);
                    publish(temp, target);
                } finally {
                    Files.deleteIfExists(temp);
                }
                reply(request, 201, "Файл загружен");
            }
            case "GET" -> {
                try (var input = FileChannel.open(target)) {
                    request.sendResponseHeaders(200, input.size());
                    Channels.newInputStream(input).transferTo(request.getResponseBody());
                }
            }
            case "DELETE" -> {
                Files.delete(target);
                reply(request, 200, "Файл удалён");
            }
            default -> reply(request, 405, "Неизвестная операция");
        }
    }

    // Два одновременных запроса с одним именем не должны перезаписать друг друга.
    private synchronized void publish(Path temp, Path target) throws IOException {
        Files.move(temp, target);
    }

    private static void reply(HttpExchange request, int code, String message) throws IOException {
        byte[] bytes = message.getBytes(UTF_8);
        request.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
        request.sendResponseHeaders(code, bytes.length);
        request.getResponseBody().write(bytes);
    }

    private static void error(HttpExchange request, int code, String message) {
        try {
            if (request.getResponseCode() == -1) reply(request, code, message);
        } catch (IOException ignored) {
            // Клиент уже отключился.
        }
    }
}
