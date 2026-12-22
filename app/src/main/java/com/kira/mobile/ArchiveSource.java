package com.kira.mobile;

import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;

/**
 * 2.8.0: one way to walk any archive (ZIP, 7z, RAR): the files one after another, without writing them to storage.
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

    /** Reader for the format, by its first bytes; null when it is neither 7z nor RAR. */
    static ArchiveSource open(File f, String format) throws IOException {
        if ("7z".equals(format)) return new SevenZip(new RandomAccessFile(f, "r"));
        if ("RAR".equals(format)) return new Rar(new RandomAccessFile(f, "r"));
        return null;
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
