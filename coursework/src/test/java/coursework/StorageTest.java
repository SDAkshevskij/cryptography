package coursework;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.file.*;
import java.util.Arrays;
import java.util.Comparator;
import java.util.Random;
import java.util.concurrent.*;

public class StorageTest {
    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("course-test");
        var pool = Executors.newFixedThreadPool(4);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = server.getAddress().getPort();
        Path data = dir.resolve("data");
        server.createContext("/", new Server(data)::handle);
        server.setExecutor(pool);
        server.start();
        try {
            Api alice = new Api(port);
            Api bob = new Api(port);
            fails(alice.list(), "Войдите");
            fails(alice.register("../root", "123"), "Логин");
            alice.register("Алиса", "пароль").join();
            fails(bob.register("Алиса", "другой"), "существует");
            fails(bob.login("Алиса", "другой"), "Неверный");
            alice.login("Алиса", "пароль").join();
            bob.register("Bob", "abc").join();
            bob.login("Bob", "abc").join();
            fails(bob.delete("../Алиса.auth"), "имя");
            String key = "0123456789abcdef".repeat(2);
            String name = "тест +#%?.bin";
            Path input = dir.resolve(name);
            Path copy = dir.resolve("copy");
            Path stored = data.resolve("Алиса").resolve(name);
            Files.writeString(input, "Пример");
            fails(alice.transfer(name, input, FileCrypto.MAGENTA, "00", false), "цифры");
            for (FileCrypto cipher : FileCrypto.values()) {
                for (int size : new int[]{0, 1, 15, 16, 17, 65537}) {
                    byte[] content = new byte[size];
                    new Random(size).nextBytes(content);
                    Files.write(input, content);
                    alice.transfer(name, input, cipher, key, false).join();
                    check(alice.list().join().equals("/" + name + "\t" + (size + 49) + "\n"));
                    check(bob.list().join().isEmpty());
                    fails(bob.delete(name), "не найден");
                    fails(bob.transfer(name, copy, cipher, key, true), "не найден");
                    fails(alice.transfer(name, copy, cipher, "00".repeat(16), true), "ключ");
                    check(Files.notExists(copy));
                    alice.transfer(name, copy, cipher, key, true).join();
                    check(Files.mismatch(input, copy) == -1);
                    Files.delete(copy);
                    byte[] encrypted = Files.readAllBytes(stored);
                    if (size >= 16) check(!Arrays.equals(content, Arrays.copyOfRange(encrypted, 17, 17 + size)));
                    encrypted[17] ^= 1;
                    Files.write(stored, encrypted);
                    fails(alice.transfer(name, copy, cipher, key, true), "повреждён");
                    check(Files.notExists(copy));
                    alice.delete(name).join();
                }
            }

            var first = alice.transfer(name, input, FileCrypto.Camellia, key, false);
            var second = alice.transfer(name, input, FileCrypto.Camellia, key, false);
            CompletableFuture.allOf(first, second).handle((done, error) -> null).join();
            check(first.isCompletedExceptionally() != second.isCompletedExceptionally());
            fails(first.isCompletedExceptionally() ? first : second, "существует");

            server.removeContext("/");
            server.createContext("/", new Server(data)::handle);
            fails(alice.list(), "Войдите");
            alice.login("Алиса", "пароль").join();
            fails(alice.transfer(name, copy, FileCrypto.MAGENTA, key, true), "алгоритм");
            Files.writeString(copy, "Старый файл");
            fails(alice.transfer(name, copy, FileCrypto.Camellia, key, true), "copy");
            check(Files.readString(copy).equals("Старый файл"));
            Files.delete(copy);
            alice.transfer(name, copy, FileCrypto.Camellia, key, true).join();
            check(Files.mismatch(input, copy) == -1);
            alice.logout().join();
            fails(alice.list(), "Войдите");
            System.out.println("Сетевые проверки пройдены");
        } finally {
            server.stop(0);
            pool.shutdownNow();
            try (var paths = Files.walk(dir)) {
                for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) Files.delete(path);
            }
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
