package com.kira.mobile;

import java.io.InputStream;

/** Feeds a stream to the rule matcher in chunks; the matcher keeps its state, so literals split across chunks are found. */
final class StreamFeeder {
    private static final int CHUNK = 256 * 1024;
    /** One reusable buffer per worker thread instead of a new 1 MB array for every file. */
    private static final ThreadLocal<byte[]> BUF = new ThreadLocal<byte[]>() {
        @Override protected byte[] initialValue() { return new byte[CHUNK]; }
    };
    private StreamFeeder() {}

    /** Lets a long read stop as soon as the user presses "Oprește scanarea". */
    interface Cancel { boolean cancelled(); }

    static long feed(ContentRules.Matcher m, InputStream in, long limit) throws Exception { return feed(m, in, limit, null); }

    /** @return number of bytes consumed (at most {@code limit}). */
    static long feed(ContentRules.Matcher m, InputStream in, long limit, Cancel cancel) throws Exception { return feed(m, null, in, limit, cancel); }

    /** Same, feeding the YARA-lite scanner too (2.4.0); {@code y} may be null. */
    static long feed(ContentRules.Matcher m, YaraLite.Scanner y, InputStream in, long limit, Cancel cancel) throws Exception {
        byte[] buf = BUF.get();
        long total = 0;
        m.reset();
        while (total < limit) {
            if (cancel != null && cancel.cancelled()) break;
            int want = (int) Math.min(CHUNK, limit - total);
            int got = 0, n;
            while (got < want && (n = in.read(buf, got, want - got)) > 0) got += n;
            if (got <= 0) break;
            total += got;
            m.feed(buf, got);      // the automaton keeps its state between chunks: no overlap needed
            if (y != null) y.feed(buf, got);
            if (got < want) break;
        }
        return total;
    }
}
