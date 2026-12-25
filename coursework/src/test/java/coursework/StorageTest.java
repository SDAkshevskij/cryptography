package coursework;

import javax.net.ssl.SSLHandshakeException;
import java.io.IOException;
import java.net.URI;
import java.net.http.*;
import java.nio.file.*;
import java.util.Arrays;
import java.util.Comparator;
import java.util.Random;
import java.util.concurrent.*;

public class StorageTest {
    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("course-test");
        Path data = dir.resolve("data");
        var pool = Executors.newFixedThreadPool(4);
        Path tls = dir.resolve(".tls");
        var server = new Server(data).listen(0, tls);
        int port = server.getAddress().getPort();
        server.setExecutor(pool);
        server.start();
        try {
            Path other = dir.resolve("other");
            Tls.server(other);
            try {
                new Api(port, other).list().join();
                throw new AssertionError("Принят чужой сертификат");
            } catch (CompletionException e) {
                if (!(e.getCause() instanceof SSLHandshakeException)) throw e;
            }
            Api alice = new Api(port, tls);
            Api bob = new Api(port, tls);
            checkRequests(port, tls);
            fails(alice.list(), "Войдите");
            fails(alice.changePassword("old", "new"), "Войдите");
            fails(alice.login("Unknown", "test"), "Неверный");
            fails(alice.register("Bob", "  "), "пароль");
            fails(alice.register("Bob", "я".repeat(513)), "пароль");
            fails(alice.register("../root", "123"), "Логин");
            alice.register("Алиса", "пароль").join();
            fails(bob.register("Алиса", "другой"), "существует");
            fails(bob.login("Алиса", "другой"), "Неверный");
            alice.login("Алиса", "пароль").join();
            bob.register("Bob", "abc").join();
            bob.login("Bob", "abc").join();
            for (String invalid : new String[]{"../Алиса.auth", ".", "..", " ", "я".repeat(128)})
                fails(bob.delete(invalid), "имя");
            checkDamagedFiles(dir);

            String name = "тест +#%?.bin";
            Path input = dir.resolve(name);
            Path copy = dir.resolve("copy");
            Path stored = data.resolve("Алиса").resolve(name);
            Files.writeString(input, "Пример");
            fails(alice.upload(name, input, FileCrypto.MAGENTA, 64), "длина");
            for (FileCrypto cipher : FileCrypto.values()) {
                for (int size : new int[]{0, 1, 15, 16, 17, 65537}) {
                    byte[] content = new byte[size];
                    new Random(size).nextBytes(content);
                    Files.write(input, content);
                    alice.upload(name, input, cipher, 128 + (size % 3) * 64).join();
                    check(alice.list().join().equals("/" + name + "\t" + (size + FileCrypto.OVERHEAD) + "\n"));
                    check(bob.list().join().isEmpty());
                    fails(bob.delete(name), "не найден");
                    fails(bob.download(name, copy, "abc"), "не найден");
                    if (size == 0) fails(alice.download(name, copy, "ошибка"), "пароль");
                    check(Files.notExists(copy));
                    alice.download(name, copy, "пароль").join();
                    check(Files.mismatch(input, copy) == -1);
                    Files.delete(copy);
                    byte[] encrypted = Files.readAllBytes(stored);
                    int start = FileCrypto.HEADER;
                    if (size >= 16) check(!Arrays.equals(content, Arrays.copyOfRange(encrypted, start, start + size)));
                    encrypted[start] ^= 1;
                    Files.write(stored, encrypted);
                    fails(alice.download(name, copy, "пароль"), "повреждён");
                    check(Files.notExists(copy));
                    alice.delete(name).join();
                }
            }

            var first = alice.upload(name, input, FileCrypto.Camellia, 256);
            var second = alice.upload(name, input, FileCrypto.Camellia, 256);
            CompletableFuture.allOf(first, second).handle((done, error) -> null).join();
            check(first.isCompletedExceptionally() != second.isCompletedExceptionally());
            fails(first.isCompletedExceptionally() ? first : second, "существует");

            byte[] original = Files.readAllBytes(stored);
            alice.upload("другой", input, FileCrypto.MAGENTA, 192).join();
            byte[] secondFile = Files.readAllBytes(stored.resolveSibling("другой"));
            int end = 3 + DiffieHellman.SIZE;
            check(!Arrays.equals(original, 3, end, secondFile, 3, end));
            Files.copy(stored, stored.resolveSibling("подмена"));
            fails(alice.download("подмена", copy, "пароль"), "повреждён");
            check(Files.notExists(copy));

            // Первый клиент вышел. У нового клиента есть только сертификат, логин и пароль.
            alice.logout().join();
            Path device = Files.createDirectory(dir.resolve("new-device"));
            Files.copy(tls.resolve("server.cer"), device.resolve("server.cer"));
            var next = new Api(port, device);
            next.login("Алиса", "пароль").join();
            Files.writeString(copy, "Старый файл");
            fails(next.download(name, copy, "пароль"), "copy");
            check(Files.readString(copy).equals("Старый файл"));
            Files.delete(copy);
            next.download(name, copy, "пароль").join();
            check(Files.mismatch(input, copy) == -1);
            Files.delete(copy);
            next.upload("третий", input, FileCrypto.MAGENTA, 128).join();
            alice.login("Алиса", "пароль").join();
            fails(next.changePassword("ошибка", "новый"), "пароль");
            next.changePassword("пароль", "новый").join();
            check(Arrays.equals(original, Files.readAllBytes(stored)));
            fails(alice.list(), "Войдите");
            fails(alice.login("Алиса", "пароль"), "Неверный");

            server.stop(0);
            server = new Server(data).listen(0, tls);
            server.setExecutor(pool);
            server.start();
            port = server.getAddress().getPort();
            var third = new Api(port, device);
            third.login("Алиса", "новый").join();
            for (String filename : new String[]{name, "другой", "третий"}) {
                third.download(filename, copy, "новый").join();
                check(Files.mismatch(input, copy) == -1);
                Files.delete(copy);
            }
            third.logout().join();
            fails(third.list(), "Войдите");
            Path record = data.resolve("Алиса.auth");
            var lines = Files.readAllLines(record);
            lines.set(2, "00".repeat(DiffieHellman.SIZE));
            Files.write(record, lines);
            fails(third.login("Алиса", "новый"), "повреждена");
            System.out.println("HTTPS, файлы, три клиента, смена пароля и проверка ключей пройдены");
        } finally {
            server.stop(0);
            pool.shutdownNow();
            try (var paths = Files.walk(dir)) {
                for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) Files.delete(path);
            }
        }
    }

    private static void checkRequests(int port, Path tls) throws Exception {
        var http = HttpClient.newBuilder().sslContext(Tls.client(tls)).build();
        var base = URI.create("https://" + Tls.HOST + ":" + port);
        String login = "x".repeat(48);
        String record = Account.create(login, "a".repeat(1024), new DiffieHellman());
        String[] fields = record.split("\n");
        for (int i = 0; i < fields.length; i++) {
            String[] broken = fields.clone();
            broken[i] = "00";
            post(http, base.resolve("/register?" + login), String.join("\n", broken), 400);
        }
        post(http, base.resolve("/register?" + login), record, 200);
        post(http, base.resolve("/salt?" + login), "x".repeat(2048), 200);
        post(http, base.resolve("/salt?" + login), "x".repeat(2049), 400);
        post(http, base.resolve("/salt?" + login + "x"), "", 400);
        post(http, base.resolve("/salt"), "", 400);
        post(http, base.resolve("/password?" + login), fields[1] + "\n" + record, 401);
    }

    private static void post(HttpClient http, URI uri, String body, int expected) throws Exception {
        var request = HttpRequest.newBuilder(uri).POST(HttpRequest.BodyPublishers.ofString(body)).build();
        int code = http.send(request, HttpResponse.BodyHandlers.discarding()).statusCode();
        if (code != expected) throw new AssertionError(uri + ": " + code + " вместо " + expected);
    }

    private static void checkDamagedFiles(Path dir) throws IOException {
        Path input = Files.writeString(dir.resolve("plain"), "Данные");
        Path file = dir.resolve("encrypted"), copy = dir.resolve("restored");
        var pair = new DiffieHellman();
        FileCrypto.Camellia.encrypt(input, file, "plain", 128, pair.publicKey());
        byte[] original = Files.readAllBytes(file);
        // Версия, номер шифра, длина ключа, IV, тег и обрезанный заголовок.
        for (int offset : new int[]{0, 1, 2, FileCrypto.HEADER - 1, original.length - 1, -1}) {
            byte[] damaged = original.clone();
            if (offset < 0) damaged = Arrays.copyOf(original, 10);
            else damaged[offset] ^= 0x7f;
            Files.write(file, damaged);
            try {
                FileCrypto.decrypt(file, copy, "plain", pair);
                throw new AssertionError("Принят повреждённый файл, позиция " + offset);
            } catch (IOException expected) {
                check(expected.getMessage().contains("Повреждён") || expected.getMessage().contains("повреждён"));
                check(Files.notExists(copy));
            }
        }
        try (var paths = Files.list(dir)) {
            check(paths.noneMatch(p -> p.toString().endsWith(".tmp")));
        }
    }

    private static void fails(CompletableFuture<String> task, String reason) {
        try {
            task.join();
            throw new AssertionError("Ожидалась ошибка: " + reason);
        } catch (CompletionException e) {
            if (!e.getCause().getMessage().contains(reason)) throw e;
        }
    }

    private static void check(boolean ok) {
        if (!ok) throw new AssertionError();
    }
}
