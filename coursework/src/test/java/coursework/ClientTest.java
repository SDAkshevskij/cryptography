package coursework;

import javax.swing.*;
import java.awt.*;
import java.nio.file.*;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

public class ClientTest {
    public static void main(String[] args) throws Exception {
        if (GraphicsEnvironment.isHeadless()) {
            System.out.println("Swing пропущен: нет графического экрана");
            return;
        }
        // Скрипт запускает тест в отдельном пустом каталоге с собственным сертификатом.
        if (Files.exists(Tls.DIRECTORY) || Files.exists(Path.of("data")))
            throw new IllegalStateException("Запускайте через ./run.sh test в изолированном каталоге");
        var server = new Server(Path.of("data")).listen(0, Tls.DIRECTORY);
        server.start();
        try {
            Client.main(new String[]{String.valueOf(server.getAddress().getPort())});
            await("окно входа", () -> visible(JPasswordField.class).size() == 1);
            SwingUtilities.invokeAndWait(() -> {
                visible(JTextField.class).get(0).setText("demo");
                visible(JPasswordField.class).get(0).setText("pass");
            });
            click("Регистрация");
            status("Регистрация завершена");
            click("Войти");
            status("Вход выполнен. Файлов в хранилище — 0");
            click("Скачать");
            status("Выберите файл");
            click("Обновить");
            status("Список обновлён");

            Path source = Files.writeString(Path.of("original.txt"), "Тест Swing").toAbsolutePath();
            Path copy = source.resolveSibling("copy.txt");
            click("Загрузить");
            choose(source);
            status("Файлов в хранилище — 1");
            selectFile();
            click("Скачать");
            choose(copy);
            confirm("pass");
            status("Сохранено в");
            if (Files.mismatch(source, copy) != -1) throw new AssertionError("Содержимое изменилось");
            selectFile();
            click("Удалить");
            confirm();
            status("Файл удалён. Файлов в хранилище — 0");

            click("Сменить пароль");
            confirm("pass", "new", "other");
            status("Новые пароли не совпадают");
            click("Сменить пароль");
            confirm("pass", "new", "new");
            status("Пароль изменён");
            click("Войти");
            status("Ошибка. Введите пароль");
            SwingUtilities.invokeAndWait(() -> visible(JPasswordField.class).get(0).setText("new"));
            click("Войти");
            status("Вход выполнен");
            click("Выйти");
            status("Сеанс завершён");
            System.out.println("Swing: регистрация, передача файла, смена пароля и выход пройдены");
        } finally {
            SwingUtilities.invokeAndWait(() -> {
                for (Window w : Window.getWindows()) w.dispose();
            });
            server.stop(0);
        }
    }

    private static void selectFile() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            JTable table = visible(JTable.class).get(0);
            if (!"/original.txt".equals(table.getValueAt(0, 0))) throw new AssertionError("Имя файла");
            table.setRowSelectionInterval(0, 0);
        });
    }

    private static void status(String text) throws Exception {
        await(text, () -> visible(JLabel.class).stream().anyMatch(l -> l.getText().contains(text)));
    }

    private static void click(String text) throws Exception {
        await(text, () -> {
            for (JButton button : visible(JButton.class)) {
                if (text.equals(button.getText()) && button.isEnabled()) {
                    SwingUtilities.invokeLater(() -> button.doClick(0));
                    return true;
                }
            }
            return false;
        });
    }

    private static void choose(Path file) throws Exception {
        await("выбор файла", () -> {
            var dialogs = visible(JFileChooser.class);
            if (dialogs.isEmpty()) return false;
            dialogs.get(0).setSelectedFile(file.toFile());
            dialogs.get(0).approveSelection();
            return true;
        });
    }

    private static void confirm(String... passwords) throws Exception {
        await("подтверждение", () -> {
            var panes = visible(JOptionPane.class);
            if (panes.isEmpty()) return false;
            var fields = visible(JPasswordField.class);
            for (int i = 0; i < passwords.length; i++) fields.get(i).setText(passwords[i]);
            panes.get(0).setValue(JOptionPane.OK_OPTION);
            return true;
        });
    }

    // Действия с компонентами выполняются в EDT, ожидание — в потоке теста.
    private static void await(String step, BooleanSupplier action) throws Exception {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(60);
        boolean[] done = {false};
        while (System.nanoTime() < end) {
            SwingUtilities.invokeAndWait(() -> done[0] = action.getAsBoolean());
            if (done[0]) return;
            Thread.sleep(50);
        }
        throw new AssertionError("Таймаут: " + step);
    }

    private static <T> List<T> visible(Class<T> type) {
        List<T> result = new ArrayList<>();
        for (Window w : Window.getWindows()) collect(w, type, result);
        return result;
    }

    private static <T> void collect(Component c, Class<T> type, List<T> result) {
        if (!c.isShowing()) return;
        if (type.isInstance(c)) result.add(type.cast(c));
        if (c instanceof Container panel)
            for (Component child : panel.getComponents()) collect(child, type, result);
    }
}
