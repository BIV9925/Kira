package com.kira.mobile;

import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;

/**
 * 2.8.0: one way to walk any archive (ZIP, 7z, RAR, and since 2.9.0 GZIP and TAR): the files one after another, without writing them to storage.
 * The formats are read by Kira's own code (no libraries, no native code): a hostile archive can at worst cause an error.
 */
abstract class ArchiveSource implements Closeable {
    /** Not a damaged archive: a variant Kira does not know how to open. */
    static final class Unsupported extends IOException { Unsupported(String m) { super(m); } }
    /** The archive (or its list of files) needs a password. */
    static final class Locked extends IOException { Locked() { super("parolă"); } }

    /** The biggest decompression window Kira accepts (memory on the phone). */
    static final int MAX_WINDOW = 64 * 1024 * 1024;

    String name = "";
    boolean directory;
    /** Set when this entry cannot be read (password, unknown method): the walker reports it and goes on. */
    String unreadable;
    /** A damaged file inside does not stop the walk (7z and RAR know where the next one starts). */
    boolean skipsDamaged = true;

    /** Moves to the next file. False at the end. */
    abstract boolean next() throws IOException;
    /** Reads from the current file; -1 at its end. */
    abstract int read(byte[] b) throws IOException;
    @Override public void close() throws IOException {}

    /** Reader for the format, by its first bytes; null for an unknown format. */
    static ArchiveSource open(File f, String format) throws IOException {
        if ("7z".equals(format)) return new SevenZip(new RandomAccessFile(f, "r"));
        if ("RAR".equals(format)) return new Rar(new RandomAccessFile(f, "r"));
        if ("GZIP".equals(format)) return gzip(f);
        if ("TAR".equals(format)) return new Tar(new java.io.FileInputStream(f));
        return null;
    }

    /** A .gz holds one file, without a reliable name. */
    private static ArchiveSource gzip(File f) throws IOException {
        final InputStream raw = new java.io.FileInputStream(f);
        final java.util.zip.GZIPInputStream z;
        try { z = new java.util.zip.GZIPInputStream(raw, 32 * 1024); } catch (IOException e) { raw.close(); throw e; }
        ArchiveSource s = new ArchiveSource() {
            private boolean given;
            @Override boolean next() { if (given) return false; given = true; name = "conținut"; return true; }
            @Override int read(byte[] b) throws IOException { return z.read(b); }
            @Override public void close() throws IOException { z.close(); }
        };
        s.skipsDamaged = false;
        return s;
    }

    /** TAR (ustar and GNU): blocks of 512 bytes, a header before each file. */
    private static final class Tar extends ArchiveSource {
        private final InputStream in; private long left, padding; private String longName;
        Tar(InputStream in) { this.in = in; skipsDamaged = false; }
        @Override public void close() throws IOException { in.close(); }

        private int full(byte[] b) throws IOException {
            int n = 0, k;
            while (n < b.length && (k = in.read(b, n, b.length - n)) > 0) n += k;
            return n;
        }
        private void skip(long n) throws IOException {
            byte[] b = new byte[8192];
            while (n > 0) { int k = in.read(b, 0, (int) Math.min(b.length, n)); if (k < 0) throw new java.io.EOFException("arhivă incompletă"); n -= k; }
        }
        private static String str(byte[] b, int o, int n) {
            int e = o;
            while (e < o + n && b[e] != 0) e++;
            return new String(b, o, e - o, java.nio.charset.StandardCharsets.UTF_8);
        }
        private static long size(byte[] h) throws IOException {
            long v = 0;
            if ((h[124] & 128) != 0) { for (int i = 125; i < 136; i++) v = (v << 8) | (h[i] & 255); }
            else for (int i = 124; i < 136; i++) { if (h[i] >= '0' && h[i] <= '7') v = v * 8 + (h[i] - '0'); else if (h[i] != ' ' || v > 0) break; }
            if (v < 0) throw new IOException("dimensiune greșită");
            return v;
        }
        @Override boolean next() throws IOException {
            byte[] h = new byte[512];
            while (true) {
                skip(left + padding);
                left = padding = 0;
                int n = full(h);
                if (n == 0 || h[0] == 0 && h[156] == 0) return false;
                if (n < 512) throw new java.io.EOFException("arhivă incompletă");
                long size = size(h);
                padding = (512 - size % 512) % 512;
                int type = h[156] & 255;
                if (type == 'L' || type == 'x') {                       // the real (long) name of the next file
                    if (size > 65536) { left = size; continue; }
                    byte[] d = new byte[(int) size];
                    if (full(d) < d.length) throw new java.io.EOFException("arhivă incompletă");
                    String t = str(d, 0, d.length);
                    if (type == 'L') longName = t;
                    else { java.util.regex.Matcher m = java.util.regex.Pattern.compile("(?m)^\\d+ path=(.+)$").matcher(t); if (m.find()) longName = m.group(1); }
                    continue;
                }
                left = size;
                if (type == 'g' || type == 'K') continue;
                String prefix = h[257] == 'u' && h[262] == 0 ? str(h, 345, 155) : "";
                name = longName != null ? longName : prefix.isEmpty() ? str(h, 0, 100) : prefix + "/" + str(h, 0, 100);
                longName = null;
                directory = type == '5' || name.endsWith("/");
                return true;
            }
        }
        @Override int read(byte[] b) throws IOException {
            if (left <= 0) return -1;
            int k = in.read(b, 0, (int) Math.min(b.length, left));
            if (k < 0) throw new java.io.EOFException("arhivă incompletă");
            left -= k;
            return k;
        }
    }

    static ArchiveSource zip(final java.util.zip.ZipInputStream z) {
        ArchiveSource s = new ArchiveSource() {
            @Override boolean next() throws IOException {
                java.util.zip.ZipEntry e = z.getNextEntry();
                if (e == null) return false;
                name = e.getName(); directory = e.isDirectory();
                return true;
            }
            @Override int read(byte[] b) throws IOException { return z.read(b); }
        };
        s.skipsDamaged = false;
        return s;
    }

    /** Part of a file as a stream. */
    static final class Slice extends InputStream {
        private final RandomAccessFile f; private long pos; private final long end;
        private final byte[] buf = new byte[32 * 1024]; private int at, have;
        Slice(RandomAccessFile f, long pos, long len) throws IOException {
            if (pos < 0 || len < 0 || pos + len > f.length() || pos + len < 0) throw new java.io.EOFException("arhivă incompletă");
            this.f = f; this.pos = pos; end = pos + len;
        }
        private boolean fill() throws IOException {
            if (at < have) return true;
            if (pos >= end) return false;
            f.seek(pos);
            have = f.read(buf, 0, (int) Math.min(buf.length, end - pos)); at = 0;
            if (have <= 0) { have = 0; return false; }
            pos += have;
            return true;
        }
        @Override public int read() throws IOException { return fill() ? buf[at++] & 0xff : -1; }
        @Override public int read(byte[] b, int o, int n) throws IOException {
            if (n == 0) return 0;
            if (!fill()) return -1;
            int k = Math.min(n, have - at);
            System.arraycopy(buf, at, b, o, k); at += k;
            return k;
        }
    }
}
