package bridge.program;

import java.util.HexFormat;

import bridge.Err;

/** Byte and number formatting. */
public final class Bytes {
    private Bytes() {}

    /** Unsigned little/big-endian integer of `n` bytes. */
    public static long rd(byte[] b, int off, int n, boolean big) {
        long v = 0;
        for (int i = 0; i < n; i++) v = (v << 8) | (b[big ? off + i : off + n - 1 - i] & 0xff);
        return v;
    }

    public static String toHex(byte[] b) {
        return HexFormat.of().formatHex(b);
    }

    public static byte[] fromHex(String s) {
        String t = s.replaceAll("[\\s,]", "");
        if (t.startsWith("0x")) t = t.substring(2);
        if (t.length() % 2 != 0) throw Err.badArgs("odd hex length: " + s);
        byte[] out = new byte[t.length() / 2];
        try {
            for (int i = 0; i < out.length; i++) out[i] = (byte) Integer.parseInt(t.substring(i * 2, i * 2 + 2), 16);
        } catch (NumberFormatException e) {
            throw Err.badArgs("not hex bytes: " + s);
        }
        return out;
    }

    public static String hex(long v) {
        return "0x" + Long.toHexString(v);
    }

    public static boolean printable(byte b) {
        int c = b & 0xff;
        return (c >= 0x20 && c < 0x7f) || c == '\t';
    }

    /** NUL-terminated ASCII at `off`. */
    public static String cstring(byte[] b, int off) {
        StringBuilder sb = new StringBuilder();
        for (int i = off; i >= 0 && i < b.length && b[i] != 0; i++) sb.append((char) (b[i] & 0x7f));
        return sb.toString();
    }
}
