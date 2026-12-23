package com.kira.mobile;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.MessageDigest;

/**
 * 3.0.0: copies that are checked before anything is deleted, and reads with a hard limit.
 * Pure Java (no Android), so the offline tests cover it.
 */
final class SafeCopy {
    private SafeCopy() {}

    /** Left free on the phone after a copy: a full storage makes Android itself misbehave. */
    static final long RESERVE = 64L * 1024 * 1024;

    static final class Done { String sha256; long size; }

    /** Error with a text for the user. */
    static final class CopyException extends IOException { CopyException(String m) { super(m); } }

    /**
     * Copies {@code in} to {@code target}, XOR {@code mask}, waits until the bytes are on the storage, reads the copy back and
     * compares it with what was read from the source. On any problem the target is deleted and an error is thrown.
     * @param expected SHA-256 seen by the scanner, or null when it is not known
     */
    static Done store(InputStream in, File target, byte mask, long max, String expected) throws Exception {
        Done d = new Done();
        boolean ok = false;
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            try (FileOutputStream out = new FileOutputStream(target)) {
                byte[] buf = new byte[65536]; int n; long checked = -1;
                while ((n = in.read(buf)) > 0) {
                    d.size += n;
                    if (d.size > max) throw new CopyException("fișierul e prea mare pentru carantină (peste " + (max >> 20) + " MB). Șterge-l tu din aplicația Fișiere");
                    if (checked < 0 || d.size - checked > 16L * 1024 * 1024) {          // free space is asked every 16 MB, not for every piece
                        checked = d.size;
                        if (room(target.getParentFile()) < RESERVE) throw new CopyException("nu e destul spațiu liber pe telefon");
                    }
                    md.update(buf, 0, n);
                    xor(buf, n, mask);
                    out.write(buf, 0, n);
                }
                out.flush();
                out.getFD().sync();
            }
            d.sha256 = Hashing.hex(md.digest());
            if (expected != null && !expected.isEmpty() && !expected.equalsIgnoreCase(d.sha256))
                throw new CopyException("fișierul s-a schimbat după scanare. Scanează-l din nou");
            if (target.length() != d.size || !d.sha256.equals(hash(target, mask))) throw new CopyException("copia nu este identică cu originalul");
            ok = true;
            return d;
        } finally { if (!ok) target.delete(); }
    }

    /** Free space for this app; unknown (0 from a broken file system) counts as enough: the write itself will fail if it is not. */
    static long room(File dir) {
        long free = dir == null ? 0 : dir.getUsableSpace();
        return free == 0 && dir != null && dir.getTotalSpace() == 0 ? Long.MAX_VALUE : free;
    }

    /** SHA-256 of the original bytes of a masked copy. */
    static String hash(File masked, byte mask) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (InputStream in = new FileInputStream(masked)) {
            byte[] buf = new byte[65536]; int n;
            while ((n = in.read(buf)) > 0) { xor(buf, n, mask); md.update(buf, 0, n); }
        }
        return Hashing.hex(md.digest());
    }

    /** Writes the original bytes of a masked copy to {@code out}. @return their size and fingerprint */
    static Done unmask(File masked, byte mask, OutputStream out) throws Exception {
        Done d = new Done();
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (InputStream in = new FileInputStream(masked)) {
            byte[] buf = new byte[65536]; int n;
            while ((n = in.read(buf)) > 0) { xor(buf, n, mask); md.update(buf, 0, n); out.write(buf, 0, n); d.size += n; }
        }
        out.flush();
        d.sha256 = Hashing.hex(md.digest());
        return d;
    }

    private static void xor(byte[] b, int n, byte mask) { for (int i = 0; i < n; i++) b[i] ^= mask; }

    // ------------------------------------------------------------------ reads with a limit

    /** Ends the stream after {@code max} bytes, whatever size the file claimed to have; {@link #cut} says that there was more. */
    static final class Capped extends FilterInputStream {
        private long left;
        boolean cut;
        Capped(InputStream in, long max) { super(in); left = max; }
        @Override public int read() throws IOException {
            if (left <= 0) { if (!cut) cut = super.read() >= 0; return -1; }
            int b = super.read();
            if (b >= 0) left--;
            return b;
        }
        @Override public int read(byte[] b, int off, int len) throws IOException {
            if (len <= 0) return 0;
            if (left <= 0) { if (!cut) cut = super.read() >= 0; return -1; }
            int n = super.read(b, off, (int) Math.min(len, left));
            if (n > 0) left -= n;
            return n;
        }
        @Override public boolean markSupported() { return false; }
    }

    /** For downloaded and imported lists: too many bytes (also after unpacking .gz) or one endless line stop the reading with an error. */
    static final class Guarded extends FilterInputStream {
        private final long max; private final int maxLine;
        private long total; private int line;
        Guarded(InputStream in, long max, int maxLine) { super(in); this.max = max; this.maxLine = maxLine; }
        @Override public int read() throws IOException {
            byte[] one = new byte[1];
            int n = read(one, 0, 1);
            return n <= 0 ? -1 : one[0] & 0xff;
        }
        @Override public int read(byte[] b, int off, int len) throws IOException {
            int n = super.read(b, off, len);
            if (n <= 0) return n;
            if ((total += n) > max) throw new CopyException("lista este prea mare (peste " + (max >> 20) + " MB)");
            for (int i = off; i < off + n; i++) if (b[i] == '\n' || b[i] == '\r') line = 0; else if (++line > maxLine) throw new CopyException("lista are un rând prea lung, nu pare o listă de semnături");
            return n;
        }
        @Override public boolean markSupported() { return false; }
    }
}
