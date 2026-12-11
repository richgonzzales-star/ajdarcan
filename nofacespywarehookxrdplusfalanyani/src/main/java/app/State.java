package app;

import com.google.gson.*;
import java.nio.file.*;
import java.util.*;

public record State(byte[] encKey, byte[] abeKey) {

    public static State parse(Path localState) {
        byte[] enc = null, abe = null;
        try {
            String json = Files.readString(localState);
            JsonObject root = JsonParser.parseString(json).getAsJsonObject();
            JsonObject crypt = root.getAsJsonObject("os_crypt");
            if (crypt == null) return new State(null, null);

            if (crypt.has("encrypted_key")) {
                byte[] raw = Base64.getDecoder().decode(crypt.get("encrypted_key").getAsString());
                if (raw.length > 5) enc = Arrays.copyOfRange(raw, 5, raw.length);
            }

            if (crypt.has("app_bound_encrypted_key")) {
                byte[] raw = Base64.getDecoder().decode(crypt.get("app_bound_encrypted_key").getAsString());
                if (raw.length > 4) abe = Arrays.copyOfRange(raw, 4, raw.length);
            }
        } catch (Exception ignored) {}
        return new State(enc, abe);
    }
}
