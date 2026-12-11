package app;

import javax.crypto.*;
import javax.crypto.spec.*;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public class Aes {

    public static String prefix(byte[] blob) {
        if (blob == null || blob.length < 3) return null;
        char a = (char) blob[0], b = (char) blob[1], c = (char) blob[2];
        if (a == 'v' && b == '1' && c == '0') return "v10";
        if (a == 'v' && b == '2' && c == '0') return "v20";
        return null;
    }

    public static byte[] decrypt(byte[] key, byte[] blob) {
        if (key == null || blob == null || blob.length < 31) return null;
        try {
            byte[] nonce = Arrays.copyOfRange(blob, 3, 15);
            byte[] ct = Arrays.copyOfRange(blob, 15, blob.length);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            return c.doFinal(ct);
        } catch (Exception e) {
            return null;
        }
    }

    public static String str(byte[] key, byte[] blob, boolean v20cookie) {
        byte[] plain = decrypt(key, blob);
        if (plain == null) return null;
        if (v20cookie && plain.length > 32)
            plain = Arrays.copyOfRange(plain, 32, plain.length);
        else if (v20cookie)
            return "";
        return new String(plain, StandardCharsets.UTF_8);
    }
}
