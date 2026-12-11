package app;

import java.nio.file.*;

public enum Browser {

    CHROME, CHROME_BETA, EDGE, BRAVE, OPERA, OPERA_GX, VIVALDI, CHROMIUM, FIREFOX;

    private static final String LOCAL = System.getenv("LOCALAPPDATA");
    private static final String ROAMING = System.getenv("APPDATA");

    public Path userData() {
        return switch (this) {
            case CHROME      -> Path.of(LOCAL, "Google", "Chrome", "User Data");
            case CHROME_BETA -> Path.of(LOCAL, "Google", "Chrome Beta", "User Data");
            case EDGE        -> Path.of(LOCAL, "Microsoft", "Edge", "User Data");
            case BRAVE     -> Path.of(LOCAL, "BraveSoftware", "Brave-Browser", "User Data");
            case OPERA     -> Path.of(ROAMING, "Opera Software", "Opera Stable");
            case OPERA_GX  -> Path.of(ROAMING, "Opera Software", "Opera GX Stable");
            case VIVALDI   -> Path.of(LOCAL, "Vivaldi", "User Data");
            case CHROMIUM  -> Path.of(LOCAL, "Chromium", "User Data");
            default        -> null;
        };
    }

    public String label() {
        return switch (this) {
            case CHROME      -> "chrome";
            case CHROME_BETA -> "chrome_beta";
            case EDGE        -> "edge";
            case BRAVE     -> "brave";
            case OPERA     -> "opera";
            case OPERA_GX  -> "opera_gx";
            case VIVALDI   -> "vivaldi";
            case CHROMIUM  -> "chromium";
            case FIREFOX   -> "firefox";
        };
    }

    public boolean chromium() {
        return this != FIREFOX;
    }

    public Path exe() {
        String pf = System.getenv("ProgramFiles");
        String pf86 = System.getenv("ProgramFiles(x86)");
        String local = LOCAL;
        return switch (this) {
            case CHROME      -> find(pf + "\\Google\\Chrome\\Application\\chrome.exe",
                                     pf86 != null ? pf86 + "\\Google\\Chrome\\Application\\chrome.exe" : null);
            case CHROME_BETA -> find(pf + "\\Google\\Chrome Beta\\Application\\chrome.exe",
                                     pf86 != null ? pf86 + "\\Google\\Chrome Beta\\Application\\chrome.exe" : null);
            case EDGE        -> find(pf + "\\Microsoft\\Edge\\Application\\msedge.exe",
                                  pf86 != null ? pf86 + "\\Microsoft\\Edge\\Application\\msedge.exe" : null);
            case BRAVE    -> find(pf + "\\BraveSoftware\\Brave-Browser\\Application\\brave.exe",
                                  pf86 != null ? pf86 + "\\BraveSoftware\\Brave-Browser\\Application\\brave.exe" : null);
            case VIVALDI  -> find(local + "\\Vivaldi\\Application\\vivaldi.exe");
            case OPERA    -> find(local + "\\Programs\\Opera\\opera.exe");
            case OPERA_GX -> find(local + "\\Programs\\Opera GX\\opera.exe");
            default       -> null;
        };
    }

    public String exeName() {
        return switch (this) {
            case CHROME, CHROME_BETA -> "chrome.exe";
            case EDGE                -> "msedge.exe";
            case BRAVE    -> "brave.exe";
            case OPERA, OPERA_GX -> "opera.exe";
            case VIVALDI  -> "vivaldi.exe";
            case CHROMIUM -> "chromium.exe";
            default       -> null;
        };
    }

    public String clsid() {
        return switch (this) {
            case CHROME      -> "{708860E0-F641-4611-8895-7D867DD3675B}";
            case CHROME_BETA -> "{DD2646BA-3707-4BF8-B9A7-038691A68FC2}";
            case EDGE        -> "{1FCBE96C-1697-43AF-9140-2897C7C69767}";
            case BRAVE       -> "{576B31AF-6369-4B6B-8560-E4B203A97A8B}";
            default          -> null;
        };
    }

    public String[] iids() {
        return switch (this) {
            case CHROME      -> new String[]{"{463ABECF-410D-407F-8AF5-0DF35A005CC8}"};
            case CHROME_BETA -> new String[]{"{B96A14B8-D0B0-44D8-BA68-2385B2A03254}"};
            case EDGE        -> new String[]{
                "{C9C2B807-7731-4F34-81B7-44FF7779522B}",
                "{05EB264E-4D60-4F34-ADB7-1F983E930A79}"
            };
            case BRAVE       -> new String[]{
                "{F396861E-0C8E-4C71-8256-2FAE6D759CE9}",
                "{5A9A9462-2FA1-4FEB-B7F2-DF3D19134463}",
                "{463ABECF-410D-407F-8AF5-0DF35A005CC8}",
                "{BFE24D59-6568-4179-8AE5-D9D53869A3E3}"
            };
            default          -> null;
        };
    }

    public int vtOff() {
        return this == EDGE ? 64 : 40;
    }

    private static Path find(String... paths) {
        for (String p : paths) {
            if (p == null) continue;
            Path pp = Path.of(p);
            if (Files.exists(pp)) return pp;
        }
        return null;
    }
}
