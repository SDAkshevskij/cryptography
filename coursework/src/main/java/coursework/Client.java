package coursework;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.net.ConnectException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Path;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.function.Consumer;

public final class Client {
    private final Api api;
    private final JFrame window = new JFrame("Зашифрованные файлы");
    private final JPanel controls = new JPanel(new BorderLayout());
    private final JLabel status = new JLabel("Зарегистрируйтесь или войдите в систему");
    private final JTextField login = new JTextField(14);
    private final JPasswordField password = new JPasswordField(14);
    private final JComboBox<FileCrypto> algorithm = new JComboBox<>(FileCrypto.values());
    private final JPasswordField key = new JPasswordField(30);
    private final DefaultTableModel files = new DefaultTableModel(new String[]{"Путь", "Размер, байт"}, 0);
    private final JTable table = new JTable(files);

    public static void main(String[] args) {
        try {
            int port = args.length == 0 ? 8080 : Integer.parseInt(args[0]);
            if (port < 1 || port > 65535) throw new NumberFormatException();
            SwingUtilities.invokeLater(() -> new Client(port));
        } catch (NumberFormatException e) {
            System.err.println("Укажите порт от 1 до 65535");
        }
    }

    private Client(int port) {
        api = new Api(port);
        window.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        window.add(controls);
        status.setBorder(BorderFactory.createEmptyBorder(8, 12, 8, 12));
        window.add(status, BorderLayout.SOUTH);
        table.setDefaultEditor(Object.class, null);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setRowHeight(24);
        table.getColumnModel().getColumn(0).setPreferredWidth(480);
        showLogin();
        window.setLocationRelativeTo(null);
        window.setVisible(true);
    }

    private JButton button(String text, Runnable action) {
        JButton button = new JButton(text);
        button.addActionListener(event -> action.run());
        return button;
    }

    private void showLogin() {
        window.setTitle("Зашифрованные файлы");
        key.setText("");
        files.setRowCount(0);
        JPanel form = new JPanel();
        form.add(new JLabel("Логин"));
        form.add(login);
        form.add(new JLabel("Пароль"));
        form.add(password);
        form.add(button("Регистрация", () -> run(api.register(login.getText(), new String(password.getPassword())),
                message -> status.setText("Регистрация завершена. Нажмите «Войти»"))));
        form.add(button("Войти", () -> run(api.login(login.getText(), new String(password.getPassword())),
                message -> showFiles())));
        controls.removeAll();
        controls.add(form);
        window.pack();
    }

    private void showFiles() {
        window.setTitle("Зашифрованные файлы — " + login.getText());
        password.setText("");
        JPanel settings = new JPanel();
        settings.add(algorithm);
        settings.add(new JLabel("Ключ (32, 48 или 64 цифры HEX)"));
        settings.add(key);
        JPanel actions = new JPanel();
        actions.add(button("Обновить", () -> refresh("Список обновлён")));
        actions.add(button("Загрузить", () -> transfer(false)));
        actions.add(button("Скачать", () -> transfer(true)));
        actions.add(button("Удалить", this::delete));
        actions.add(button("Выйти", () -> run(api.logout().exceptionally(error -> "Локальный сеанс завершён"),
                message -> showLogin())));
        controls.removeAll();
        controls.add(settings, BorderLayout.NORTH);
        controls.add(new JScrollPane(table));
        controls.add(actions, BorderLayout.SOUTH);
        window.pack();
        refresh("Вход выполнен");
    }

    private void refresh(String message) {
        run(api.list(), list -> {
            files.setRowCount(0);
            list.lines().forEach(line -> files.addRow(line.split("\t")));
            status.setText(message + ". Файлов в хранилище — " + files.getRowCount());
        });
    }

    private String selectedName() {
        int row = table.getSelectedRow();
        if (row < 0) {
            status.setText("Выберите файл в таблице");
            return null;
        }
        return files.getValueAt(row, 0).toString().substring(1);
    }

    private void delete() {
        String name = selectedName();
        if (name != null && JOptionPane.showConfirmDialog(window, "Удалить " + name + "?",
                "Подтверждение", JOptionPane.YES_NO_OPTION) == JOptionPane.YES_OPTION) {
            run(api.delete(name), this::refresh);
        }
    }

    private void transfer(boolean download) {
        JFileChooser chooser = new JFileChooser();
        String name;
        if (download) {
            name = selectedName();
            if (name == null) return;
            chooser.setSelectedFile(new java.io.File(name));
            if (chooser.showSaveDialog(window) != JFileChooser.APPROVE_OPTION) return;
        } else {
            if (chooser.showOpenDialog(window) != JFileChooser.APPROVE_OPTION) return;
            name = chooser.getSelectedFile().getName();
        }
        Path local = chooser.getSelectedFile().toPath();
        var cipher = (FileCrypto)algorithm.getSelectedItem();
        run(api.transfer(name, local, cipher, new String(key.getPassword()), download), this::refresh);
    }

    private void run(CompletableFuture<String> task, Consumer<String> success) {
        status.setText("Выполняется запрос…");
        setEnabled(controls, false);
        task.whenCompleteAsync((message, error) -> {
            setEnabled(controls, true);
            if (error == null) {
                status.setText(message);
                success.accept(message);
                return;
            }
            while (error instanceof CompletionException) error = error.getCause();
            String reason = error.getMessage();
            if (error instanceof ConnectException) reason = "Проверьте, запущен ли сервер";
            if (error instanceof FileAlreadyExistsException) reason = "Выберите новое имя для сохранения";
            status.setText("Ошибка. " + (reason == null ? "Проверьте соединение" : reason));
        }, SwingUtilities::invokeLater);
    }

    private static void setEnabled(Container panel, boolean enabled) {
        for (Component child : panel.getComponents()) {
            child.setEnabled(enabled);
            if (child instanceof JPanel subpanel) setEnabled(subpanel, enabled);
        }
    }
}
