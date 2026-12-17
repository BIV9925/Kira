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

    // ------------------------------------------------------------------ 2.6.1: big files, sampled

    /** Content rules read whole files up to this size; above it, a sample (see {@link #plan}). */
    static final long FULL = 8L * 1024 * 1024;
    /** Start and end of the file are always read: headers, data appended at the end, the index of ZIP archives. */
    static final long EDGE = 8L * 1024 * 1024;
    static final long PIECE = 1024 * 1024;
    /** Never more than this much in rules, even for huge files (time on the phone). */
    static final long MAX_SAMPLE = 512L * 1024 * 1024;

    /**
     * Which parts of a big file the content rules read: the first and last 8 MB plus 1 MB pieces spread over the whole
     * file (each at a random place inside its stretch), together at least a quarter of the file (200 MB → 50 MB).
     * Ranges are sorted, do not overlap, as {start, end}.
     */
    static long[][] plan(long size, java.util.Random rnd) {
        if (size <= FULL) return new long[][]{{0, Math.max(0, size)}};
        long target = Math.min(MAX_SAMPLE, Math.max(2 * EDGE, (size + 3) / 4));
        if (target >= size) return new long[][]{{0, size}};
        java.util.List<long[]> out = new java.util.ArrayList<long[]>();
        out.add(new long[]{0, EDGE});
        long midStart = EDGE, midEnd = size - EDGE;
        long pieces = Math.max(0, (target - 2 * EDGE) / PIECE);
        if (pieces > 0 && midEnd - midStart > PIECE) {
            double stretch = (double) (midEnd - midStart) / pieces;
            for (long i = 0; i < pieces; i++) {
                long a = midStart + (long) (i * stretch);
                long room = (long) stretch - PIECE;
                if (room > 0) a += (long) (rnd.nextDouble() * room);
                long b = Math.min(a + PIECE, midEnd);
                if (b > a) out.add(new long[]{a, b});
            }
        }
        out.add(new long[]{midEnd, size});
        return out.toArray(new long[0][]);
    }

    static long planned(long[][] ranges) { long t = 0; for (long[] r : ranges) t += r[1] - r[0]; return t; }

    /**
     * Reads the WHOLE stream (so a digest around it sees every byte) and gives the rule engines only the planned ranges.
     * {@code pos} = bytes of the file already consumed before (e.g. the header). The matchers are reset at every gap, so
     * nothing can match across two pieces that are not next to each other. @return bytes given to the rules.
     */
    static long feedSampled(ContentRules.Matcher m, YaraLite.Scanner y, InputStream in, long pos, long[][] ranges, Cancel cancel) throws Exception {
        byte[] buf = BUF.get();
        long fed = 0, lastEnd = pos;   // the caller fed everything before pos (the header), so the first piece continues it
        int ri = 0;
        while (true) {
            if (cancel != null && cancel.cancelled()) break;
            int n = in.read(buf, 0, buf.length);
            if (n <= 0) break;
            long bStart = pos, bEnd = pos + n;
            while (ri < ranges.length && ranges[ri][1] <= bStart) ri++;
            for (int k = ri; k < ranges.length && ranges[k][0] < bEnd; k++) {
                long a = Math.max(bStart, ranges[k][0]), b = Math.min(bEnd, ranges[k][1]);
                if (b <= a) continue;
                if (a != lastEnd) { m.reset(); if (y != null) y.jumpTo(a); }
                int off = (int) (a - bStart), len = (int) (b - a);
                byte[] part = off == 0 ? buf : java.util.Arrays.copyOfRange(buf, off, off + len);
                m.feed(part, len);
                if (y != null) y.feed(part, len);
                fed += len; lastEnd = b;
            }
            pos = bEnd;
        }
        return fed;
    }
}
