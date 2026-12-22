package com.kira.mobile;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;

/** 2.8.0: LZMA and LZMA2 decompression (the format is in the public domain), used for 7z archives. Pure Java. */
final class Lzma extends InputStream {
    private static final int STATES = 12, STEP = 64 * 1024;

    private final InputStream in;
    private final boolean two;           // LZMA2: a chain of chunks
    private long left;                   // bytes still to produce (LZMA: whole stream, LZMA2: this chunk)
    private boolean finished, stored;

    // window
    private final byte[] win;
    private int wpos, rpos, ready;
    private long total;
    private int pendLen, pendDist;

    // range coder
    private int range, code;

    // model
    private int lc, lp, pb, state, rep0, rep1, rep2, rep3;
    private final short[] isMatch = new short[STATES << 4], isRep = new short[STATES], isRep0 = new short[STATES], isRep1 = new short[STATES], isRep2 = new short[STATES],
        isRep0Long = new short[STATES << 4], slots = new short[4 << 6], special = new short[128], align = new short[16];
    private short[] literal = new short[0];
    private final Len lenCoder = new Len(), repCoder = new Len();
    private boolean propsSet;

    private static final class Len {
        final short[] choice = new short[2], low = new short[16 << 3], mid = new short[16 << 3], high = new short[256];
        void clear() { fill(choice); fill(low); fill(mid); fill(high); }
    }
    private static void fill(short[] p) { Arrays.fill(p, (short) 1024); }

    /** LZMA with 5 property bytes. */
    static Lzma lzma(InputStream in, byte[] props, long size) throws IOException {
        if (props == null || props.length < 5) throw new IOException("7z: LZMA");
        long dict = (props[1] & 0xffL) | (props[2] & 0xffL) << 8 | (props[3] & 0xffL) << 16 | (props[4] & 0xffL) << 24;
        Lzma l = new Lzma(in, false, dict, size);
        l.props(props[0] & 0xff);
        l.clear();
        l.left = size;
        l.initRange();
        return l;
    }

    /** LZMA2 with its one property byte. */
    static Lzma lzma2(InputStream in, byte[] props, long size) throws IOException {
        int p = props == null || props.length < 1 ? 41 : props[0] & 0xff;
        if (p > 40) throw new IOException("7z: LZMA2");
        return new Lzma(in, true, p == 40 ? 0xffffffffL : (long) (2 | p & 1) << (p / 2 + 11), size);
    }

    private Lzma(InputStream in, boolean two, long dict, long size) throws IOException {
        this.in = in; this.two = two;
        long w = Math.max(STEP, Math.min(dict, Math.max(0, size)));
        if (w > MAX()) throw new ArchiveSource.Unsupported("cere prea multă memorie");
        win = new byte[(int) w];
    }
    private static int MAX() { return ArchiveSource.MAX_WINDOW; }

    private void props(int p) throws IOException {
        if (p >= 225) throw new IOException("LZMA: proprietăți");
        lc = p % 9; p /= 9; lp = p % 5; pb = p / 5;
        int n = 0x300 << (lc + lp);
        if (literal.length != n) literal = new short[n];
        propsSet = true;
    }

    private void clear() {
        fill(isMatch); fill(isRep); fill(isRep0); fill(isRep1); fill(isRep2); fill(isRep0Long); fill(slots); fill(special); fill(align); fill(literal);
        lenCoder.clear(); repCoder.clear();
        state = rep0 = rep1 = rep2 = rep3 = 0;
    }

    private int next() throws IOException { int b = in.read(); if (b < 0) throw new EOFException("LZMA"); return b; }

    private void initRange() throws IOException {
        if (next() != 0) throw new IOException("LZMA: început greșit");
        range = -1; code = 0;
        for (int i = 0; i < 4; i++) code = code << 8 | next();
    }

    // ------------------------------------------------------------------ InputStream

    @Override public int read() throws IOException { byte[] b = new byte[1]; return read(b, 0, 1) < 0 ? -1 : b[0] & 0xff; }

    @Override public int read(byte[] b, int off, int len) throws IOException {
        if (len == 0) return 0;
        while (ready == 0) { if (finished) return -1; produce(); }
        int n = Math.min(Math.min(len, ready), win.length - rpos);
        System.arraycopy(win, rpos, b, off, n);
        rpos += n; if (rpos == win.length) rpos = 0;
        ready -= n;
        return n;
    }

    private void produce() throws IOException {
        if (two && left == 0) { chunk(); if (finished) return; }
        if (left == 0) { finished = true; return; }
        int n = (int) Math.min(left, STEP);
        if (stored) for (int i = 0; i < n; i++) put((byte) next());
        else n = decode(n);
        left -= n; ready += n;
        if (n == 0) finished = true;
    }

    private void chunk() throws IOException {
        int c = next();
        if (c == 0) { finished = true; return; }
        if (c < 0x80) {
            if (c > 2) throw new IOException("LZMA2: bloc greșit");
            if (c == 1) total = 0;
            stored = true; left = (next() << 8 | next()) + 1;
            return;
        }
        stored = false;
        left = ((c & 0x1f) << 16 | next() << 8 | next()) + 1;
        next(); next();                                     // packed size: the decoder stops by itself
        int mode = c >> 5 & 3;
        if (mode == 3) total = 0;
        if (mode >= 2) props(next());
        if (!propsSet) throw new IOException("LZMA2: fără proprietăți");
        if (mode >= 1) clear();
        pendLen = 0;
        initRange();
    }

    private void put(byte b) { win[wpos++] = b; if (wpos == win.length) wpos = 0; total++; }
    private int back(int dist) throws IOException { if (dist < 0 || dist >= total || dist >= win.length) throw new IOException("LZMA: date greșite"); int p = wpos - dist - 1; if (p < 0) p += win.length; return win[p] & 0xff; }

    // ------------------------------------------------------------------ decoder

    private int bit(short[] p, int i) throws IOException {
        int v = p[i], bound = (range >>> 11) * v, r;
        if ((code ^ 0x80000000) < (bound ^ 0x80000000)) { range = bound; p[i] = (short) (v + (2048 - v >> 5)); r = 0; }
        else { range -= bound; code -= bound; p[i] = (short) (v - (v >> 5)); r = 1; }
        if ((range & 0xff000000) == 0) { range <<= 8; code = code << 8 | next(); }
        return r;
    }
    private int tree(short[] p, int base, int bits) throws IOException { int m = 1; for (int i = 0; i < bits; i++) m = m << 1 | bit(p, base + m); return m - (1 << bits); }
    private int reverse(short[] p, int base, int bits) throws IOException {
        int m = 1, s = 0;
        for (int i = 0; i < bits; i++) { int b = bit(p, base + m); m = m << 1 | b; s |= b << i; }
        return s;
    }
    private int direct(int bits) throws IOException {
        int r = 0;
        while (bits-- > 0) {
            range >>>= 1; code -= range;
            int t = code >> 31;
            code += range & t;
            r = (r << 1) + t + 1;
            if ((range & 0xff000000) == 0) { range <<= 8; code = code << 8 | next(); }
        }
        return r;
    }
    private int length(Len l, int ps) throws IOException {
        if (bit(l.choice, 0) == 0) return 2 + tree(l.low, ps << 3, 3);
        if (bit(l.choice, 1) == 0) return 10 + tree(l.mid, ps << 3, 3);
        return 18 + tree(l.high, 0, 8);
    }

    /** Produces up to n bytes; fewer only at an end mark. */
    private int decode(int n) throws IOException {
        int made = 0;
        while (made < n) {
            if (pendLen > 0) { put((byte) back(pendDist)); pendLen--; made++; continue; }
            int ps = (int) total & (1 << pb) - 1;
            if (bit(isMatch, (state << 4) + ps) == 0) {
                int prev = total == 0 ? 0 : back(0);
                int base = 0x300 * ((((int) total & (1 << lp) - 1) << lc) + (prev >> 8 - lc)), sym = 1;
                if (state >= 7) {
                    int m = back(rep0);
                    do {
                        int mb = m >> 7 & 1; m <<= 1;
                        int b = bit(literal, base + (1 + mb << 8) + sym);
                        sym = sym << 1 | b;
                        if (mb != b) break;
                    } while (sym < 0x100);
                }
                while (sym < 0x100) sym = sym << 1 | bit(literal, base + sym);
                put((byte) sym); made++;
                state = state < 4 ? 0 : state < 10 ? state - 3 : state - 6;
                continue;
            }
            int len;
            if (bit(isRep, state) != 0) {
                if (total == 0) throw new IOException("LZMA: date greșite");
                if (bit(isRep0, state) == 0) {
                    if (bit(isRep0Long, (state << 4) + ps) == 0) { state = state < 7 ? 9 : 11; check(); put((byte) back(rep0)); made++; continue; }
                } else {
                    int d;
                    if (bit(isRep1, state) == 0) d = rep1;
                    else { if (bit(isRep2, state) == 0) d = rep2; else { d = rep3; rep3 = rep2; } rep2 = rep1; }
                    rep1 = rep0; rep0 = d;
                }
                len = length(repCoder, ps);
                state = state < 7 ? 8 : 11;
            } else {
                rep3 = rep2; rep2 = rep1; rep1 = rep0;
                len = length(lenCoder, ps);
                state = state < 7 ? 7 : 10;
                int slot = tree(slots, Math.min(len - 2, 3) << 6, 6);
                if (slot < 4) rep0 = slot;
                else {
                    int b = (slot >> 1) - 1;
                    rep0 = (2 | slot & 1) << b;
                    if (slot < 14) rep0 += reverse(special, rep0 - slot, b);
                    else rep0 += (direct(b - 4) << 4) + reverse(align, 0, 4);
                }
                if (rep0 == -1) { finished = true; return made; }       // end mark
            }
            check();
            pendLen = len; pendDist = rep0;
        }
        return made;
    }

    private void check() throws IOException { if (rep0 < 0 || rep0 >= total || rep0 >= win.length) throw new IOException("LZMA: date greșite"); }
}
