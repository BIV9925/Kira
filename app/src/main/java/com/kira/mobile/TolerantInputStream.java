package com.kira.mobile;

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;

/**
 * 2.1.6: keeps what was already read when the app that provides a file reports an error.
 *
 * Some content providers (Downloads through the file picker, file managers, cloud apps) send the file
 * through a pipe and "close it with an error" at the end, or fail in the middle. Android then throws an
 * IOException on the last read or on close(), although every byte (e.g. the 68 bytes of EICAR) has already
 * arrived. Before 2.1.6 Kira threw the whole read away and showed "Eroare internă la citire (IOException)".
 *
 * Here an error after the first byte ends the stream (as if the file ended there) and is remembered,
 * so the scanner can still analyse the content and say that the read was partial.
 * An error before any byte arrived is thrown as before, so the caller can try another way to open the file.
 */
final class TolerantInputStream extends FilterInputStream {
    private long count;
    private IOException error;

    TolerantInputStream(InputStream in) { super(in); }

    /** Bytes delivered so far. */
    long count() { return count; }
    /** The error that ended the stream early, or null when it ended normally. */
    IOException error() { return error; }

    @Override public int read() throws IOException {
        if (error != null) return -1;
        try {
            int b = super.read();
            if (b >= 0) count++;
            return b;
        } catch (IOException e) { return fail(e); }
    }

    @Override public int read(byte[] b, int off, int len) throws IOException {
        if (error != null) return -1;
        try {
            int n = super.read(b, off, len);
            if (n > 0) count += n;
            return n;
        } catch (IOException e) { return fail(e); }
    }

    @Override public long skip(long n) throws IOException {
        if (error != null) return 0;
        try { long s = super.skip(n); count += Math.max(0, s); return s; } catch (IOException e) { fail(e); return 0; }
    }

    private int fail(IOException e) throws IOException {
        if (count == 0) throw e;      // nothing read: let the caller try another way
        error = e;
        return -1;
    }

    /** An error on close (e.g. "Remote error" from a pipe) never cancels a read that already has data. */
    @Override public void close() throws IOException {
        try { super.close(); }
        catch (IOException e) { if (count == 0) throw e; if (error == null) error = e; }
    }

    /** Short, safe description for the result screen (no file content, at most 80 characters). */
    static String describe(Throwable e) {
        if (e == null) return "";
        String m = e.getMessage();
        String s = e.getClass().getSimpleName() + (m == null || m.trim().isEmpty() ? "" : ": " + m.trim());
        s = s.replaceAll("[\\r\\n\\t]+", " ");
        return s.length() <= 80 ? s : s.substring(0, 79) + "…";
    }
}
