package app;

import com.sun.jna.platform.win32.*;

public class Dpapi {

    public static byte[] decrypt(byte[] data) {
        WinCrypt.DATA_BLOB in = new WinCrypt.DATA_BLOB(data);
        WinCrypt.DATA_BLOB out = new WinCrypt.DATA_BLOB();
        if (!Crypt32.INSTANCE.CryptUnprotectData(in, null, null, null, null, 0, out))
            throw new RuntimeException("DPAPI:" + Integer.toHexString(Kernel32.INSTANCE.GetLastError()));
        byte[] result = out.getData();
        Kernel32.INSTANCE.LocalFree(out.pbData);
        return result;
    }
}
