package coursework;

import javax.net.ssl.*;
import java.nio.file.*;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.HexFormat;

final class Tls {
    static final Path DIRECTORY = Path.of(".tls");

    static final String HOST = System.getenv().getOrDefault("STORAGE_IP", "127.0.0.1");

    static SSLContext server(Path dir) throws Exception {
        if (Files.notExists(dir)) createIdentity(dir);
        char[] password = Files.readString(dir.resolve("password")).toCharArray();
        var keys = KeyStore.getInstance(dir.resolve("server.p12").toFile(), password);
        var managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        managers.init(keys, password);
        var context = SSLContext.getInstance("TLS");
        context.init(managers.getKeyManagers(), null, null);
        return context;
    }

    private static void createIdentity(Path dir) throws Exception {
        Path temp = Files.createTempDirectory(dir.toAbsolutePath().getParent(), ".tls-");
        byte[] random = new byte[32];
        new SecureRandom().nextBytes(random);
        String password = HexFormat.of().formatHex(random);
        Files.writeString(temp.resolve("password"), password);
        Path store = temp.resolve("server.p12");
        String keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        int result = new ProcessBuilder(keytool, "-genkeypair", "-alias", "server", "-keyalg", "RSA",
                "-keysize", "3072", "-validity", "365", "-dname", "CN=localhost", "-ext", "SAN=ip:" + HOST,
                "-storetype", "PKCS12", "-keystore", store.toString(), "-storepass:file", temp.resolve("password").toString())
                .inheritIO().start().waitFor();
        if (result != 0) throw new IllegalStateException("Не удалось создать сертификат сервера");
        var keys = KeyStore.getInstance(store.toFile(), password.toCharArray());
        Files.write(temp.resolve("server.cer"), keys.getCertificate("server").getEncoded());
        Files.move(temp, dir);
    }

    static SSLContext client(Path dir) throws Exception {
        var trusted = KeyStore.getInstance("PKCS12");
        trusted.load(null);
        try (var input = Files.newInputStream(dir.resolve("server.cer"))) {
            var cert = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(input);
            cert.checkValidity();
            trusted.setCertificateEntry("server", cert);
        }
        var managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        managers.init(trusted);
        var context = SSLContext.getInstance("TLS");
        context.init(null, managers.getTrustManagers(), null);
        return context;
    }
}
