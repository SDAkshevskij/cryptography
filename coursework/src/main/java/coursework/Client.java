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
    private final JComboBox<Integer> bits = new JComboBox<>(new Integer[]{128, 192, 256});
    private final DefaultTableModel files = new DefaultTableModel(new String[]{"Путь", "Размер, байт"}, 0);
    private final JTable table = new JTable(files);

    public static void main(String[] args) {
        try {
            int port = args.length == 0 ? 8080 : Integer.parseInt(args[0]);
            if (port < 1 || port > 65535) throw new NumberFormatException();
            Api api = new Api(port, Tls.DIRECTORY);
            SwingUtilities.invokeLater(() -> new Client(api));
        } catch (NumberFormatException e) {
            System.err.println("Укажите порт от 1 до 65535");
        } catch (Exception e) {
            JOptionPane.showMessageDialog(null, "Запустите сервер и проверьте сертификат .tls/server.cer.\n" + e.getMessage());
        }
    }

    private Client(Api api) {
        this.api = api;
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
        password.setText("");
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
        controls.add(form, BorderLayout.NORTH);
        controls.add(new JLabel("  Сохраните пароль. Без него восстановить файлы нельзя."), BorderLayout.SOUTH);
        window.pack();
    }

    private void showFiles() {
        window.setTitle("Зашифрованные файлы — " + login.getText());
        password.setText("");
        JPanel settings = new JPanel();
        settings.add(new JLabel("При загрузке"));
        settings.add(algorithm);
        settings.add(new JLabel("Длина ключа, бит"));
        settings.add(bits);
        JPanel actions = new JPanel();
        actions.add(button("Обновить", () -> refresh("Список обновлён")));
        actions.add(button("Загрузить", () -> transfer(false)));
        actions.add(button("Скачать", () -> transfer(true)));
        actions.add(button("Удалить", this::delete));
        actions.add(button("Сменить пароль", this::changePassword));
        actions.add(button("Выйти", () -> run(api.logout().exceptionally(error -> "Локальный сеанс завершён"),
                message -> showLogin())));
        controls.removeAll();
        controls.add(settings, BorderLayout.NORTH);
        controls.add(new JScrollPane(table));
        controls.add(actions, BorderLayout.SOUTH);
        window.pack();
        window.setLocationRelativeTo(null);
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
        if (download) {
            var field = new JPasswordField(20);
            if (JOptionPane.showConfirmDialog(window, field, "Пароль аккаунта для расшифрования",
                    JOptionPane.OK_CANCEL_OPTION) == JOptionPane.OK_OPTION)
                run(api.download(name, local, new String(field.getPassword())), this::refresh);
        } else {
            run(api.upload(name, local, (FileCrypto)algorithm.getSelectedItem(), (Integer)bits.getSelectedItem()), this::refresh);
        }
    }

    private void changePassword() {
        var old = new JPasswordField(20);
        var next = new JPasswordField(20);
        var repeat = new JPasswordField(20);
        Object[] form = {"Текущий пароль", old, "Новый пароль", next, "Повторите пароль", repeat};
        if (JOptionPane.showConfirmDialog(window, form, "Смена пароля", JOptionPane.OK_CANCEL_OPTION)
                != JOptionPane.OK_OPTION) return;
        if (!java.util.Arrays.equals(next.getPassword(), repeat.getPassword())) {
            status.setText("Новые пароли не совпадают");
            return;
        }
        run(api.changePassword(new String(old.getPassword()), new String(next.getPassword())), message -> showLogin());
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
            if ("Войдите в систему".equals(reason)) showLogin();
            if (error instanceof javax.net.ssl.SSLException) reason = "Проверьте сертификат сервера";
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
