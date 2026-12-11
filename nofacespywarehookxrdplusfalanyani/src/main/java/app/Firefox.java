package app;

import java.nio.file.*;
import java.util.*;

public class Firefox {

    public static void extract(Path outDir) {
        Path profiles = Path.of(System.getenv("APPDATA"), "Mozilla", "Firefox", "Profiles");
        if (!Files.isDirectory(profiles)) return;

        System.out.println("[*] firefox");

        try (var dirs = Files.newDirectoryStream(profiles)) {
            for (Path p : dirs) {
                if (!Files.isDirectory(p)) continue;
                Path db = p.resolve("cookies.sqlite");
                if (!Files.exists(db)) continue;

                Path tmp = Db.copy(db);
                if (tmp == null) continue;

                var rows = Db.query(tmp,
                        "SELECT host, name, value, path, isSecure, expiry FROM moz_cookies",
                        rs -> {
                            try {
                                return new String[]{
                                        rs.getString(1),
                                        rs.getString(1).startsWith(".") ? "TRUE" : "FALSE",
                                        rs.getString(4),
                                        rs.getInt(5) != 0 ? "TRUE" : "FALSE",
                                        String.valueOf(rs.getLong(6)),
                                        rs.getString(2),
                                        rs.getString(3)};
                            } catch (Exception e) { return null; }
                        });

                Db.cleanup(tmp);
                if (rows.isEmpty()) continue;

                String name = p.getFileName().toString();
                Netscape.cookies(outDir.resolve("firefox_" + name + "_cookies.txt"), rows);
                System.out.println("  [+] " + name + " cookies: " + rows.size());
            }
        } catch (Exception ignored) {}
    }
}
