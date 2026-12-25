package coursework;

import com.sun.net.httpserver.*;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;

import static coursework.Account.HEX;
import static java.nio.charset.StandardCharsets.UTF_8;

public final class Server {
    private final Map<String, Path> sessions = new ConcurrentHashMap<>();
    private final Path data;

    Server(Path data) throws IOException {
        this.data = Files.createDirectories(data);
    }

    public static void main(String[] args) throws Exception {
        int port = args.length == 0 ? 8080 : Integer.parseInt(args[0]); 
        var server = new Server(Path.of("data")).listen(port, Tls.DIRECTORY);
        server.setExecutor(Executors.newFixedThreadPool(8));
        server.start();
        System.out.println("Сервер запущен на https://" + Tls.HOST + ":" + server.getAddress().getPort());
    }

    HttpsServer listen(int port, Path tls) throws Exception {
        var context = Tls.server(tls);
        var server = HttpsServer.create(new InetSocketAddress(Tls.HOST, port), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(context) {
            public void configure(HttpsParameters params) {
                var settings = context.getDefaultSSLParameters();
                settings.setProtocols(new String[]{"TLSv1.3"});
                params.setSSLParameters(settings);
            }
        });
        server.createContext("/", this::handle);
        return server;
    }

    void handle(HttpExchange request) {
        try {
            String path = request.getRequestURI().getPath();
            String method = request.getRequestMethod();
            if (method.equals("POST") && (path.equals("/register") || path.equals("/login")
                    || path.equals("/salt") || path.equals("/password"))) {
                account(request, path);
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

    private void account(HttpExchange request, String path) throws IOException {
        String login = request.getRequestURI().getQuery();
        if (login == null || !login.matches("[\\p{L}0-9_-]{1,48}")) {
            reply(request, 400, "Логин — 1–48 букв, цифр, _ или -");
            return;
        }
        byte[] body = request.getRequestBody().readNBytes(2049);
        if (body.length > 2048) {
            reply(request, 400, "Слишком большой запрос");
            return;
        }
        String result;
        try {
            result = update(login, path, new String(body, UTF_8), request.getRequestHeaders().getFirst("Authorization"));
        } catch (IllegalArgumentException e) {
            reply(request, 400, "Неверная запись ключа");
            return;
        }
        if (result == null) reply(request, 401, "Неверный логин или пароль");
        else reply(request, 200, result);
    }

    // Чтение и замена записи выполняются вместе, чтобы вход не пересёкся со сменой пароля.
    private synchronized String update(String login, String path, String body, String auth) throws IOException {
        Path record = data.resolve(login + ".auth");
        Path folder = data.resolve(login);
        if (path.equals("/register")) {
            if (Files.exists(record)) throw new FileAlreadyExistsException(login);
            save(record, body, null);
            return "Регистрация завершена";
        }
        if (!Files.exists(record)) return null;
        var lines = Files.readAllLines(record);
        if (lines.size() != 4) throw new IllegalArgumentException();
        if (path.equals("/salt")) return lines.get(0);
        String[] parts = body.split("\n", 2);
        if (!Sha256.equal(HEX.parseHex(lines.get(1)), Sha256.hash(HEX.parseHex(parts[0])))) return null;
        if (path.equals("/password")) {
            if (auth == null || !folder.equals(sessions.get(auth)) || parts.length != 2) return null;
            save(record, parts[1], lines.get(2));
            sessions.values().removeIf(folder::equals);
            return "Пароль изменён. Войдите заново";
        }
        String token = HEX.formatHex(Account.random(32));
        sessions.put("Bearer " + token, Files.createDirectories(folder));
        return token + "\n" + lines.get(2) + "\n" + lines.get(3);
    }

    // Строки файла .auth — соль, хеш данных входа, открытый ключ A и зашифрованный a с HMAC.
    private void save(Path record, String body, String previousPublicKey) throws IOException {
        String[] fields = body.split("\n", -1);
        if (fields.length != 4 || HEX.parseHex(fields[0]).length != 16 || HEX.parseHex(fields[1]).length != 32
                || HEX.parseHex(fields[2]).length != DiffieHellman.SIZE
                || HEX.parseHex(fields[3]).length != Account.SEALED_SIZE) throw new IllegalArgumentException();
        if (previousPublicKey != null && !previousPublicKey.equals(fields[2])) throw new IllegalArgumentException();
        fields[1] = HEX.formatHex(Sha256.hash(HEX.parseHex(fields[1])));
        Path temp = Files.createTempFile(data, "account", ".tmp");
        try {
            Files.write(temp, java.util.List.of(fields));
            Files.move(temp, record, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(temp);
        }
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
