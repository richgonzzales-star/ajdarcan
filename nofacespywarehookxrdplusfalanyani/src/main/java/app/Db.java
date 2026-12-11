package app;

import java.nio.file.*;
import java.sql.*;
import java.util.*;
import java.util.function.Function;

public class Db {

    public static Path copy(Path src) {
        try {
            Path tmp = Files.createTempFile("_db", ".sqlite");
            Files.copy(src, tmp, StandardCopyOption.REPLACE_EXISTING);
            copyWal(src, tmp);
            return tmp;
        } catch (Exception e) {
            return null;
        }
    }

    public static Path copyForced(Path src, String exeName) {
        Path tmp = copy(src);
        if (tmp != null) return tmp;
        killNet(exeName);
        for (int i = 0; i < 20; i++) {
            tmp = copy(src);
            if (tmp != null) return tmp;
            try { Thread.sleep(50); } catch (Exception e) {}
        }
        return null;
    }

    private static void killNet(String exeName) {
        try {
            new ProcessBuilder("cmd", "/c", "wmic", "process", "where",
                "name='" + exeName + "' and commandline like '%network.mojom.NetworkService%'",
                "delete")
                .redirectErrorStream(true).start().waitFor(5, java.util.concurrent.TimeUnit.SECONDS);
        } catch (Exception e) {}
    }

    private static void copyWal(Path src, Path tmp) {
        for (String ext : List.of("-wal", "-shm")) {
            Path w = Path.of(src + ext);
            if (Files.exists(w))
                try { Files.copy(w, Path.of(tmp + ext), StandardCopyOption.REPLACE_EXISTING); } catch (Exception e) {}
        }
    }

    public static <T> List<T> query(Path db, String sql, Function<ResultSet, T> map) {
        List<T> out = new ArrayList<>();
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:" + db);
             Statement s = c.createStatement();
             ResultSet rs = s.executeQuery(sql)) {
            while (rs.next()) {
                T item = map.apply(rs);
                if (item != null) out.add(item);
            }
        } catch (Exception ignored) {}
        return out;
    }

    public static <T> List<T> queryDirect(Path db, String sql, Function<ResultSet, T> map) {
        List<T> out = new ArrayList<>();
        try (Connection c = DriverManager.getConnection("jdbc:sqlite:file:" + db.toString().replace("\\", "/") + "?mode=ro&immutable=1");
             Statement s = c.createStatement();
             ResultSet rs = s.executeQuery(sql)) {
            while (rs.next()) {
                T item = map.apply(rs);
                if (item != null) out.add(item);
            }
        } catch (Exception ignored) {}
        return out;
    }

    public static void cleanup(Path db) {
        try { Files.deleteIfExists(db); } catch (Exception ignored) {}
        try { Files.deleteIfExists(Path.of(db + "-wal")); } catch (Exception ignored) {}
        try { Files.deleteIfExists(Path.of(db + "-shm")); } catch (Exception ignored) {}
    }
}
