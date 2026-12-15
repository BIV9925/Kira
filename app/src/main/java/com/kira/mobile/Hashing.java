package com.kira.mobile;

import java.io.InputStream;
import java.security.MessageDigest;
import java.util.Locale;

final class Hashing {
    private Hashing() {}

    static String hex(byte[] b) {
        StringBuilder s = new StringBuilder(b.length * 2);
        for (byte x : b) s.append(String.format(Locale.ROOT, "%02x", x & 0xff));
        return s.toString();
    }

    static String sha256(byte[] data) {
        try { return hex(MessageDigest.getInstance("SHA-256").digest(data)); }
        catch (Exception e) { throw new IllegalStateException(e); }
    }

    static byte[] sha256Raw(byte[] data) {
        try { return MessageDigest.getInstance("SHA-256").digest(data); }
        catch (Exception e) { throw new IllegalStateException(e); }
    }

    /** Streams the input; keeps the first {@code headBytes} bytes in {@code head} for content rules. */
    static String sha256(InputStream in, byte[] head, int[] headLen, long[] total) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] buf = new byte[65536]; int n; long t = 0; int h = 0;
        while ((n = in.read(buf)) != -1) {
            md.update(buf, 0, n);
            if (head != null && h < head.length) {
                int k = Math.min(n, head.length - h);
                System.arraycopy(buf, 0, head, h, k);
                h += k;
            }
            t += n;
        }
        if (headLen != null) headLen[0] = h;
        if (total != null) total[0] = t;
        return hex(md.digest());
    }
}
