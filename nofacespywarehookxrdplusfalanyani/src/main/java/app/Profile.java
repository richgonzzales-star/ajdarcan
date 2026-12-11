package app;

import java.nio.file.*;
import java.util.*;

public class Profile {

    public final String name;
    public final Path path;

    Profile(String name, Path path) {
        this.name = name;
        this.path = path;
    }

    public Path cookieDb() {
        Path net = path.resolve("Network").resolve("Cookies");
        if (Files.exists(net)) return net;
        return path.resolve("Cookies");
    }

    public Path loginDb() {
        return path.resolve("Login Data");
    }

    public static List<Profile> scan(Path userData) {
        List<Profile> out = new ArrayList<>();
        add(out, userData, "Default");
        add(out, userData, "Guest Profile");
        add(out, userData, "System Profile");
        for (int i = 1; i <= 20; i++)
            add(out, userData, "Profile " + i);
        return out;
    }

    private static void add(List<Profile> list, Path base, String name) {
        Path p = base.resolve(name);
        if (Files.isDirectory(p)) list.add(new Profile(name, p));
    }
}
