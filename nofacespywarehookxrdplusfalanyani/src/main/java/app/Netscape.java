package app;

import java.io.*;
import java.nio.file.*;
import java.util.*;

public class Netscape {

    public static String[] cookie(String host, String path, int secure, long expiry, String name, String val) {
        String sub = host.startsWith(".") ? "TRUE" : "FALSE";
        String sec = secure != 0 ? "TRUE" : "FALSE";
        long exp = chromeToUnix(expiry);
        return new String[]{host, sub, path, sec, String.valueOf(exp), name, val};
    }

    public static void cookies(Path file, List<String[]> rows) {
        try (PrintWriter w = new PrintWriter(Files.newBufferedWriter(file))) {
            w.println("# Netscape HTTP Cookie File");
            for (String[] r : rows)
                w.println(String.join("\t", r));
        } catch (Exception ignored) {}
    }

    public static void passwords(Path file, List<String[]> rows) {
        try (PrintWriter w = new PrintWriter(Files.newBufferedWriter(file))) {
            for (String[] r : rows)
                w.println(String.join("\t", r));
        } catch (Exception ignored) {}
    }

    private static long chromeToUnix(long chrome) {
        if (chrome <= 0) return 0;
        return (chrome / 1_000_000L) - 11644473600L;
    }
}
