package com.kira.mobile;

import java.io.EOFException;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.CRC32;

/**
 * 2.8.0: reads RAR archives, version 5 (RAR 5-7) and version 4 (RAR 3-4). Only decompression, only to check the files inside.
 * Reported instead of opened: passwords, archives split in several parts, RAR 2.x and the rare PPMd text compression.
 */
final class Rar extends ArchiveSource {
    private static final int MAX_BLOCK = 2 * 1024 * 1024;

    private final RandomAccessFile f;
    private final boolean five;
    private long at;                       // next block in the archive
    private boolean ended, volume;

    // current file
    private long left, packStart, packSize;
    private boolean stored, unknownSize, checked, crcKnown, solidBroken;
    private int crc;
    private final CRC32 sum = new CRC32();
    private Slice raw;
    private Unpacker unpacker;
    private boolean unpacking;

    Rar(RandomAccessFile f) throws IOException {
        this.f = f;
        byte[] s = new byte[8];
        try {
            f.seek(0); f.readFully(s);
            five = s[6] == 1 && s[7] == 0;
            if (!five && s[6] != 0) throw new Unsupported("versiune de RAR necunoscută");
            at = five ? 8 : 7;
        } catch (IOException e) { f.close(); throw e; }
    }

    @Override public void close() throws IOException { f.close(); }

    @Override boolean next() throws IOException {
        // a solid archive is one long stream: files that were skipped still have to be decompressed
        if (unpacking && !checked) { byte[] b = new byte[32768]; try { while (read(b) > 0) { } } catch (IOException e) { solidBroken = true; } }
        unreadable = null; unpacking = false; raw = null; left = 0; checked = true;
        while (!ended) {
            if (at >= f.length()) { ended = true; break; }
            if (five ? next5() : next4()) return true;
        }
        return false;
    }

    @Override int read(byte[] b) throws IOException {
        if (left == 0) return finish();
        int want = (int) Math.min(b.length, left);
        int n = stored ? raw.read(b, 0, want) : unpacker.read(b, want);
        if (n <= 0) { if (unknownSize) { left = 0; return finish(); } throw new EOFException("RAR"); }
        sum.update(b, 0, n); left -= n;
        return n;
    }

    private int finish() throws IOException {
        if (!checked) {
            checked = true;
            if (crcKnown && (unpacker == null || stored || !unpacker.inexact) && (int) sum.getValue() != crc) { if (unpacking) solidBroken = true; throw new IOException("sumă de control greșită"); }
        }
        return -1;
    }

    private void start(boolean store, boolean solid, int version, long window, long unpSize) throws IOException {
        sum.reset(); checked = false; left = unpSize; stored = store;
        if (packSize == 0 && unpSize == 0) { stored = true; return; }                 // empty file: not part of the stream
        if (store) { raw = new Slice(f, packStart, packSize); return; }
        if (!solid) solidBroken = false;
        if (solid && (solidBroken || unpacker == null)) { unreadable = "depinde de un fișier care nu a putut fi citit"; left = 0; checked = true; return; }
        if (window > MAX_WINDOW) { unreadable = "cere prea multă memorie"; solidBroken = true; left = 0; checked = true; return; }
        if (unpacker == null || !solid) unpacker = version == 5 ? new Unpacker5(window, unpacker) : new Unpacker4(window, unpacker);
        unpacker.begin(new Slice(f, packStart, packSize), solid, unknownSize ? Long.MAX_VALUE : unpSize);
        unpacking = true;
    }

    // ------------------------------------------------------------------ RAR 5

    private byte[] h; private int p;
    private int u8() throws IOException { if (p >= h.length) throw new EOFException("RAR"); return h[p++] & 0xff; }
    private long vint() throws IOException { long v = 0; for (int s = 0; s < 70; s += 7) { int b = u8(); if (s < 64) v |= (long) (b & 0x7f) << s; if ((b & 0x80) == 0) return v; } throw new IOException("RAR"); }
    private long le(int n) throws IOException { long v = 0; for (int i = 0; i < n; i++) v |= (long) u8() << 8 * i; return v; }

    private boolean next5() throws IOException {
        byte[] first = new byte[(int) Math.min(7, f.length() - at)];
        f.seek(at); f.readFully(first);
        h = first; p = 0;
        int headCrc = (int) le(4);
        long size = vint();
        if (size <= 0 || size > MAX_BLOCK) throw new IOException("RAR: antet greșit");
        int sizeLen = p - 4;
        byte[] all = new byte[sizeLen + (int) size];
        f.seek(at + 4); f.readFully(all);
        CRC32 c = new CRC32(); c.update(all, 0, all.length);
        if ((int) c.getValue() != headCrc) throw new IOException("RAR: antet corupt");
        long data = at + 4 + all.length;
        h = all; p = sizeLen;
        int type = (int) vint(), flags = (int) vint();
        long extra = (flags & 1) != 0 ? vint() : 0, dataSize = (flags & 2) != 0 ? vint() : 0;
        if (dataSize < 0 || data + dataSize < 0) throw new IOException("RAR: mărime greșită");
        at = data + dataSize;
        if (type == 4) throw new Locked();
        if (type == 5) { ended = true; return false; }
        if (type == 1) { volume = (vint() & 1) != 0; return false; }
        if (type != 2) return false;                                    // comments, recovery records
        int ff = (int) vint();
        long unp = vint();
        vint();                                                         // attributes
        if ((ff & 2) != 0) le(4);
        crcKnown = (ff & 4) != 0; crc = crcKnown ? (int) le(4) : 0;
        int comp = (int) vint(); vint();
        int n = (int) Math.min(vint(), 65536);
        if (n < 0 || n > h.length - p) throw new EOFException("RAR");
        name = new String(h, p, n, StandardCharsets.UTF_8).replace('\\', '/'); p += n;
        directory = (ff & 1) != 0;
        boolean locked = false;
        int end = h.length; p = (int) Math.max(p, end - extra);
        while (p < end) { long s = vint(); int q = p; long t = vint(); if (t == 1) locked = true; if (s <= 0 || s > end - q) break; p = q + (int) s; }
        if (directory) return true;
        packStart = data; packSize = dataSize;
        if (locked) { unreadable = "protejat cu parolă"; solidBroken = true; return true; }
        if ((flags & 0x18) != 0) { unreadable = "parte dintr-o arhivă împărțită în mai multe fișiere"; solidBroken = true; return true; }
        int method = comp >> 7 & 7;
        unknownSize = (ff & 8) != 0;
        if (method != 0 && (comp & 63) != 0) { unreadable = "versiune de RAR prea nouă"; solidBroken = true; return true; }
        if (method > 5) { unreadable = "metodă necunoscută"; solidBroken = true; return true; }
        start(method == 0, (comp & 64) != 0, 5, 0x20000L << (comp >> 10 & 15), unknownSize ? Long.MAX_VALUE : unp);
        return true;
    }

    // ------------------------------------------------------------------ RAR 3 / 4

    private boolean next4() throws IOException {
        if (f.length() - at < 7) { ended = true; return false; }
        byte[] b = new byte[7];
        f.seek(at); f.readFully(b); h = b; p = 2;
        int headCrc = b[0] & 0xff | (b[1] & 0xff) << 8;
        int type = u8(), flags = (int) le(2), size = (int) le(2);
        if (size < 7) throw new IOException("RAR: antet greșit");
        byte[] all = new byte[size];
        f.seek(at); f.readFully(all); h = all; p = 7;
        long data = at + size, add = (flags & 0x8000) != 0 && size >= 11 ? le(4) : 0;
        if (type == 0x73) { at = data; volume = (flags & 1) != 0; if ((flags & 0x80) != 0) throw new Locked(); return false; }
        if (type == 0x7b) { ended = true; return false; }
        if (type != 0x74) { at = data + add; return false; }
        CRC32 c = new CRC32(); c.update(all, 2, size - 2);
        if ((c.getValue() & 0xffff) != headCrc) throw new IOException("RAR: antet corupt");
        long unp = le(4); u8(); crc = (int) le(4); crcKnown = true; le(4);
        int ver = u8(), method = u8(), n = (int) le(2); le(4);
        if ((flags & 0x100) != 0) { add |= le(4) << 32; unp |= le(4) << 32; }
        if (add < 0 || unp < 0 || n > h.length - p) throw new EOFException("RAR");
        byte[] nm = new byte[n]; System.arraycopy(h, p, nm, 0, n);
        name = name4(nm, (flags & 0x200) != 0).replace('\\', '/');
        at = data + add; packStart = data; packSize = add; unknownSize = false;
        directory = (flags >> 5 & 7) == 7;
        if (directory) return true;
        if ((flags & 4) != 0) { unreadable = "protejat cu parolă"; solidBroken = true; return true; }
        if ((flags & 3) != 0) { unreadable = "parte dintr-o arhivă împărțită în mai multe fișiere"; solidBroken = true; return true; }
        if (method != 0x30 && ver != 29 && ver != 36) { unreadable = "RAR foarte vechi (2.x)"; solidBroken = true; return true; }
        start(method == 0x30, (flags & 0x10) != 0, 4, 0x10000L << (flags >> 5 & 7), unp);
        return true;
    }

    /** RAR 4 names: plain name, zero, then the Unicode form packed against it. */
    private static String name4(byte[] n, boolean unicode) {
        int z = 0; while (z < n.length && n[z] != 0) z++;
        if (!unicode || z == n.length) return new String(n, 0, z, unicode ? StandardCharsets.UTF_8 : StandardCharsets.ISO_8859_1);
        StringBuilder o = new StringBuilder();
        try {
            int i = z + 1, high = n[i++] & 0xff, flags = 0, bits = 0;
            while (i < n.length) {
                if (bits == 0) { flags = n[i++] & 0xff; bits = 8; if (i >= n.length) break; }
                switch (flags >> 6 & 3) {
                    case 0: o.append((char) (n[i++] & 0xff)); break;
                    case 1: o.append((char) (n[i++] & 0xff | high << 8)); break;
                    case 2: o.append((char) (n[i] & 0xff | (n[i + 1] & 0xff) << 8)); i += 2; break;
                    default:
                        int len = n[i++] & 0xff;
                        if ((len & 0x80) != 0) { int cor = n[i++] & 0xff; for (len = (len & 0x7f) + 2; len > 0; len--) o.append((char) ((n[o.length()] + cor & 0xff) | high << 8)); }
                        else for (len += 2; len > 0; len--) o.append((char) (n[o.length()] & 0xff));
                }
                flags <<= 2; bits -= 2;
            }
        } catch (IndexOutOfBoundsException e) { /* keep what was read */ }
        return o.length() == 0 ? new String(n, 0, z, StandardCharsets.ISO_8859_1) : o.toString();
    }

    // ================================================================== decompression

    /** Most significant bit first. */
    private static final class Bits {
        private final java.io.InputStream in; private long acc; private int n; int missing;
        Bits(java.io.InputStream in) { this.in = in; }
        private void fill() throws IOException { while (n <= 48) { int b = in.read(); if (b < 0) { b = 0; missing++; if (missing > 64) throw new EOFException("RAR"); } acc = acc << 8 | b; n += 8; read++; } }
        int peek16() throws IOException { if (n < 16) fill(); return (int) (acc >>> n - 16) & 0xffff; }
        void skip(int k) throws IOException { if (n < k) fill(); n -= k; }
        int get(int k) throws IOException { if (k == 0) return 0; if (n < k) fill(); n -= k; return (int) (acc >>> n) & (int) ((1L << k) - 1); }
        void align() { n -= n & 7; }
        private long read;
        /** Is there real data left, not only the padding after the end? */
        boolean more() throws IOException { peek16(); return n > 8 * missing; }
        /** Bits consumed since the start of the data. */
        long used() { return 8 * read - n; }
    }

    /** Huffman table built from code lengths (canonical codes up to 15 bits). */
    private static final class Huff {
        private final int[] limit = new int[17], pos = new int[17]; private int[] num = new int[0]; private final short[] quick = new short[1024]; private final byte[] quickLen = new byte[1024];
        void build(byte[] len, int off, int size) {
            int[] count = new int[16];
            for (int i = 0; i < size; i++) count[len[off + i] & 15]++;
            count[0] = 0;
            if (num.length < size) num = new int[size];
            java.util.Arrays.fill(num, 0);
            int upper = 0; pos[0] = 0; limit[0] = 0;
            for (int i = 1; i < 16; i++) { upper += count[i]; limit[i] = Math.min(65536, upper << 16 - i); upper = upper << 1; pos[i] = pos[i - 1] + count[i - 1]; }
            int[] next = pos.clone();
            for (int i = 0; i < size; i++) { int l = len[off + i] & 15; if (l != 0) num[next[l]++] = i; }
            for (int q = 0; q < 1024; q++) {
                int v = q << 6, l = 1; while (l < 15 && v >= limit[l]) l++;
                if (l <= 10) { quickLen[q] = (byte) l; quick[q] = (short) index(v, l); } else quickLen[q] = 0;
            }
        }
        private int index(int v, int l) { int i = pos[l] + (v - limit[l - 1] >> 16 - l); return i < 0 || i >= num.length ? 0 : num[i]; }
        int decode(Bits b) throws IOException {
            int v = b.peek16() & 0xfffe, q = v >> 6, l = quickLen[q];
            if (l > 0) { b.skip(l); return quick[q]; }
            l = 11; while (l < 15 && v >= limit[l]) l++;
            b.skip(l);
            return index(v, l);
        }
    }

    private static final class Filter { int type, channels, shift; long start; int len; }

    /** Window, copying, filters and delivery: common to both versions. */
    private abstract static class Unpacker {
        final byte[] win; final int mask;
        long pos, out, fileStart, fileEnd;          // absolute positions in the decompressed stream
        final int[] old = new int[4]; int lastLen;
        final ArrayDeque<Filter> filters = new ArrayDeque<Filter>();
        byte[] ready = new byte[0]; int readyAt;
        boolean done, inexact;
        Bits in;

        Unpacker(long window, Unpacker reuse) {
            int size = 1 << 20; long need = Math.max(window, 1 << 23);   // a filter may cover 4 MB that must still be in the window
            while (size < need) size <<= 1;
            win = reuse != null && reuse.win.length == size ? reuse.win : new byte[size];
            mask = size - 1;
        }

        void begin(Slice s, boolean solid, long size) throws IOException {
            if (solid) { filters.clear(); while (!done) step(pos + 1); }          // the end mark of the previous file
            in = new Bits(s); done = false; inexact = false; filters.clear(); ready = new byte[0]; readyAt = 0;
            if (!solid) { pos = 0; java.util.Arrays.fill(old, 0); lastLen = 0; }
            else if (pos < fileEnd) pos = fileEnd;
            out = fileStart = pos;
            fileEnd = size > Long.MAX_VALUE - pos ? Long.MAX_VALUE : pos + size;
            reset(solid);
        }
        abstract void reset(boolean solid) throws IOException;
        /** Decompresses until about {@code target}; sets done at the end of the data. */
        abstract void step(long target) throws IOException;

        int read(byte[] b, int want) throws IOException {
            while (true) {
                if (readyAt < ready.length) { int n = Math.min(want, ready.length - readyAt); System.arraycopy(ready, readyAt, b, 0, n); readyAt += n; return n; }
                Filter f = filters.peek();
                long limit = Math.min(pos, fileEnd);
                if (f != null && f.start <= out) {
                    if (f.start < out) { filters.poll(); inexact = true; continue; }
                    long end = f.start + f.len;
                    if (end <= pos || done) {
                        int n = (int) Math.max(0, Math.min(f.len, limit - out));
                        byte[] d = new byte[n];
                        for (int i = 0; i < n; i++) d[i] = win[(int) (out + i) & mask];
                        // several filters may be stacked on the same block
                        while (f != null && f.start == out && f.len >= n) { if (n == f.len) d = apply(f, d, out - fileStart); filters.poll(); f = filters.peek(); if (f != null && f.len != n) break; }
                        ready = d; readyAt = 0; out += n;
                        if (n == 0) return -1;
                        continue;
                    }
                } else {
                    long to = f == null ? limit : Math.min(limit, f.start);
                    if (to > out) {
                        int n = (int) Math.min(want, to - out), o = (int) out & mask;
                        n = Math.min(n, win.length - o);
                        System.arraycopy(win, o, b, 0, n); out += n;
                        return n;
                    }
                }
                if (done || pos >= fileEnd && f == null) return -1;
                step(pos + 0x10000);
                if (pos - out > win.length - 0x20000) { filters.clear(); inexact = true; }      // damaged data: never overwrite what was not delivered
            }
        }

        final void copy(int len, long dist) throws IOException {
            if (dist <= 0 || dist > pos || dist > win.length) throw new IOException("RAR: date corupte");
            int s = (int) (pos - dist), d = (int) pos;
            for (int i = 0; i < len; i++) win[d++ & mask] = win[s++ & mask];
            pos += len;
        }
        final void literal(int b) { win[(int) pos++ & mask] = (byte) b; }
        final void push(int dist) { old[3] = old[2]; old[2] = old[1]; old[1] = old[0]; old[0] = dist; }
        final int again(int i) { int d = old[i]; for (; i > 0; i--) old[i] = old[i - 1]; old[0] = d; return d; }

        private byte[] apply(Filter f, byte[] d, long offset) {
            int n = d.length;
            if (f.type == 0) {
                byte[] r = new byte[n];
                int s = 0;
                for (int c = 0; c < f.channels; c++) { byte prev = 0; for (int i = c; i < n; i += f.channels) r[i] = prev -= d[s++]; }
                return r;
            }
            if (f.type == 1 || f.type == 2) {
                int size = 0x1000000;
                for (int i = 0; i + 4 < n; ) {
                    int b = d[i++] & 0xff;
                    if (b != 0xe8 && (f.type != 2 || b != 0xe9)) continue;
                    int o = (int) ((i + offset) % size), a = d[i] & 0xff | (d[i + 1] & 0xff) << 8 | (d[i + 2] & 0xff) << 16 | (d[i + 3] & 0xff) << 24;
                    if (a < 0) { if (a + o >= 0) put(d, i, a + size); } else if (a < size) put(d, i, a - o);
                    i += 4;
                }
                return d;
            }
            if (f.type == 3) {
                for (int i = 0; i + 3 < n; i += 4) if (d[i + 3] == (byte) 0xeb) {
                    int o = (d[i] & 0xff | (d[i + 1] & 0xff) << 8 | (d[i + 2] & 0xff) << 16) - (int) ((offset + i) / 4);
                    d[i] = (byte) o; d[i + 1] = (byte) (o >> 8); d[i + 2] = (byte) (o >> 16);
                }
                return d;
            }
            if (f.type == 4) return picture(d, f.channels - 3, f.shift);
            if (f.type == 5) return sound(d, f.channels);
            inexact = true;                       // unknown program: only the raw data is checked
            return d;
        }
        /** 24-bit pictures: each byte is predicted from its left, upper and upper left neighbours. */
        private static byte[] picture(byte[] d, int width, int red) {
            int n = d.length, s = 0; byte[] r = new byte[n];
            for (int c = 0; c < 3; c++) {
                int prev = 0;
                for (int i = c; i < n; i += 3) {
                    int up = i - width, guess = prev;
                    if (width >= 0 && up >= 3) {
                        int a = r[up] & 0xff, b = r[up - 3] & 0xff, g = prev + a - b, pa = Math.abs(g - prev), pb = Math.abs(g - a), pc = Math.abs(g - b);
                        guess = pa <= pb && pa <= pc ? prev : pb <= pc ? a : b;
                    }
                    prev = guess - d[s++] & 0xff; r[i] = (byte) prev;
                }
            }
            if (red >= 0) for (int i = red; i < n - 2; i += 3) { r[i] += r[i + 1]; r[i + 2] += r[i + 1]; }
            return r;
        }

        /** Sound: each channel is predicted from its last differences, with weights that adapt every 32 bytes. */
        private static byte[] sound(byte[] d, int channels) {
            int n = d.length, s = 0; byte[] r = new byte[n];
            for (int c = 0; c < channels; c++) {
                int prev = 0, delta = 0, d1 = 0, d2 = 0, d3, k1 = 0, k2 = 0, k3 = 0; int[] dif = new int[7];
                for (int i = c, count = 0; i < n; i += channels, count++) {
                    d3 = d2; d2 = delta - d1; d1 = delta;
                    int cur = d[s++], v = (8 * prev + k1 * d1 + k2 * d2 + k3 * d3 >> 3) - cur & 0xff, e = cur << 3;
                    r[i] = (byte) v; delta = (byte) (v - prev); prev = v;
                    dif[0] += Math.abs(e); dif[1] += Math.abs(e - d1); dif[2] += Math.abs(e + d1); dif[3] += Math.abs(e - d2); dif[4] += Math.abs(e + d2); dif[5] += Math.abs(e - d3); dif[6] += Math.abs(e + d3);
                    if ((count & 31) != 0) continue;
                    int best = 0; for (int j = 1; j < 7; j++) if (dif[j] < dif[best]) best = j;
                    java.util.Arrays.fill(dif, 0);
                    switch (best) {
                        case 1: if (k1 >= -16) k1--; break; case 2: if (k1 < 16) k1++; break;
                        case 3: if (k2 >= -16) k2--; break; case 4: if (k2 < 16) k2++; break;
                        case 5: if (k3 >= -16) k3--; break; case 6: if (k3 < 16) k3++; break;
                    }
                }
            }
            return r;
        }

        private static void put(byte[] d, int i, int v) { d[i] = (byte) v; d[i + 1] = (byte) (v >> 8); d[i + 2] = (byte) (v >> 16); d[i + 3] = (byte) (v >> 24); }

        /** The 20 short code lengths that describe the big table. */
        final Huff lengths() throws IOException {
            byte[] l = new byte[20];
            for (int i = 0; i < 20; i++) {
                int v = in.get(4);
                if (v == 15) { int z = in.get(4); if (z == 0) l[i] = 15; else { i += z + 1; } } else l[i] = (byte) v;
            }
            Huff h = new Huff(); h.build(l, 0, 20);
            return h;
        }
    }

    private static final class Unpacker5 extends Unpacker {
        private final byte[] table = new byte[306 + 64 + 16 + 44];
        private final Huff ld = new Huff(), dd = new Huff(), ldd = new Huff(), rd = new Huff();
        private boolean tables, last; private long blockEnd = -1;
        Unpacker5(long window, Unpacker reuse) { super(window, reuse); }
        @Override void reset(boolean solid) { if (!solid) tables = false; last = false; blockEnd = -1; }

        private void block() throws IOException {
            in.align();
            int flags = in.get(8), check = in.get(8), n = (flags >> 3 & 3) + 1, size = 0, sum = 0x5a ^ flags;
            if (n == 4) throw new IOException("RAR: bloc greșit");
            for (int i = 0; i < n; i++) { int b = in.get(8); size |= b << 8 * i; sum ^= b; }
            if ((sum & 0xff) != check || size == 0) throw new IOException("RAR: bloc greșit");
            blockEnd = in.used() + 8L * (size - 1) + (flags & 7) + 1;
            last = (flags & 0x40) != 0;
            if ((flags & 0x80) != 0) {
                Huff b = lengths();
                java.util.Arrays.fill(table, (byte) 0);
                for (int i = 0; i < table.length; ) {
                    int v = b.decode(in);
                    if (v < 16) { table[i++] = (byte) v; continue; }
                    int k = (v & 1) == 0 ? in.get(3) + 3 : in.get(7) + 11; byte x = 0;
                    if (v < 18) { if (i == 0) throw new IOException("RAR: tabel greșit"); x = table[i - 1]; }
                    while (k-- > 0 && i < table.length) table[i++] = x;
                }
                ld.build(table, 0, 306); dd.build(table, 306, 64); ldd.build(table, 370, 16); rd.build(table, 386, 44);
                tables = true;
            }
            if (!tables) throw new IOException("RAR: fără tabel");
        }

        private int length(int slot) throws IOException { if (slot < 8) return 2 + slot; int b = slot / 4 - 1; return 2 + ((4 | slot & 3) << b) + in.get(b); }
        private long data() throws IOException { int n = in.get(2) + 1; long v = 0; for (int i = 0; i < n; i++) v |= (long) in.get(8) << 8 * i; return v; }

        @Override void step(long target) throws IOException {
            while (pos < target) {
                if (pos >= fileEnd && filters.isEmpty()) {
                    // even an empty file can bring the tables that the next solid file uses
                    while (!last && (blockEnd < 0 || in.used() >= blockEnd) && (blockEnd < 0 || in.more())) block();
                    done = true; return;
                }
                while (blockEnd < 0 || in.used() >= blockEnd) { if (last) { done = true; return; } block(); }
                int s = ld.decode(in);
                if (s < 256) literal(s);
                else if (s >= 262) {
                    int len = length(s - 262), slot = dd.decode(in); long dist = 1;
                    if (slot < 4) dist += slot;
                    else {
                        int b = slot / 2 - 1; dist += (long) (2 | slot & 1) << b;
                        if (b < 4) dist += in.get(b);
                        else { if (b > 4) dist += (in.get(b - 4) & 0xffffffffL) << 4; dist += ldd.decode(in); }
                    }
                    if (dist > 0x100) { len++; if (dist > 0x2000) { len++; if (dist > 0x40000) len++; } }
                    if (dist > MAX_WINDOW) throw new IOException("RAR: date corupte");
                    push((int) dist); lastLen = len; copy(len, dist);
                } else if (s == 256) {
                    Filter f = new Filter();
                    long start = data(), len = data(); f.type = in.get(3);
                    if (f.type == 0) f.channels = in.get(5) + 1;
                    if (len > 0x400000 || start > win.length || f.type > 3) throw new IOException("RAR: filtru greșit");
                    f.start = pos + start; f.len = (int) len;
                    if (filters.size() > 8192) throw new IOException("RAR: prea multe filtre");
                    if (len > 0) filters.add(f);
                } else if (s == 257) { if (lastLen != 0) copy(lastLen, old[0]); }
                else { int d = again(s - 258); lastLen = length(rd.decode(in)); copy(lastLen, d); }
            }
        }
    }

    private static final class Unpacker4 extends Unpacker {
        private static final int[] LBASE = {0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224},
            LBITS = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5}, SBASE = {0, 4, 8, 16, 32, 64, 128, 192}, SBITS = {2, 2, 3, 4, 5, 6, 6, 6};
        private static final int[] DBASE = new int[60], DBITS = new int[60];
        static {
            int[] n = {4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 14, 0, 12};
            for (int b = 0, s = 0, d = 0; b < n.length; b++) for (int j = 0; j < n[b]; j++, s++, d += 1 << b) { DBASE[s] = d; DBITS[s] = b; }
        }
        private final byte[] table = new byte[299 + 60 + 17 + 28];
        private final Huff ld = new Huff(), dd = new Huff(), ldd = new Huff(), rd = new Huff();
        private boolean tables; private int prevLow, lowRep;
        /** Filter programs seen so far: type and the last block length. */
        private final List<int[]> programs = new ArrayList<int[]>(); private int lastProgram;
        Unpacker4(long window, Unpacker reuse) { super(window, reuse); }
        @Override void reset(boolean solid) { if (!solid) { tables = false; java.util.Arrays.fill(table, (byte) 0); programs.clear(); lastProgram = 0; } first = true; }
        private boolean first;

        private void tables() throws IOException {
            in.align();
            int v = in.peek16();
            if ((v & 0x8000) != 0) throw new Unsupported("compresie PPMd");
            prevLow = lowRep = 0;
            if ((v & 0x4000) == 0) java.util.Arrays.fill(table, (byte) 0);
            in.skip(2);
            Huff b = lengths();
            for (int i = 0; i < table.length; ) {
                int c = b.decode(in);
                if (c < 16) { table[i] = (byte) (c + table[i] & 15); i++; continue; }
                int k = (c & 1) == 0 ? in.get(3) + 3 : in.get(7) + 11; byte x = 0;
                if (c < 18) { if (i == 0) throw new IOException("RAR: tabel greșit"); x = table[i - 1]; }
                while (k-- > 0 && i < table.length) table[i++] = x;
            }
            ld.build(table, 0, 299); dd.build(table, 299, 60); ldd.build(table, 359, 17); rd.build(table, 376, 28);
            tables = true;
        }

        @Override void step(long target) throws IOException {
            if (first) { first = false; if (!tables) tables(); }
            while (pos < target) {
                if (pos >= fileEnd && filters.isEmpty()) {
                    // the end mark says whether the next solid file starts with a new table
                    if (in.more() && ld.decode(in) == 256) endMark();
                    done = true; return;
                }
                int s = ld.decode(in);
                if (s < 256) literal(s);
                else if (s >= 271) {
                    int len = LBASE[s - 271] + 3 + in.get(LBITS[s - 271]), slot = dd.decode(in), b = DBITS[slot], dist = DBASE[slot] + 1;
                    if (b > 0) {
                        if (slot > 9) {
                            if (b > 4) dist += in.get(b - 4) << 4;
                            if (lowRep > 0) { lowRep--; dist += prevLow; }
                            else { int l = ldd.decode(in); if (l == 16) { lowRep = 15; dist += prevLow; } else { dist += l; prevLow = l; } }
                        } else dist += in.get(b);
                    }
                    if (dist >= 0x2000) { len++; if (dist >= 0x40000) len++; }
                    push(dist); lastLen = len; copy(len, dist);
                } else if (s == 256) { if (endMark()) { done = true; return; } }
                else if (s == 257) program();
                else if (s == 258) { if (lastLen != 0) copy(lastLen, old[0]); }
                else if (s < 263) { int d = again(s - 259), l = rd.decode(in); lastLen = LBASE[l] + 2 + in.get(LBITS[l]); copy(lastLen, d); }
                else { int dist = SBASE[s - 263] + 1 + in.get(SBITS[s - 263]); push(dist); lastLen = 2; copy(2, dist); }
            }
        }

        /** @return true at the end of this file */
        private boolean endMark() throws IOException {
            if (in.get(1) != 0) { tables(); return false; }
            tables = in.get(1) == 0;
            return true;
        }

        /** Filters are small programs; RAR itself only ever writes a few standard ones, recognised by their checksum. */
        private void program() throws IOException {
            int first = in.get(8), n = (first & 7) + 1;
            if (n == 7) n = in.get(8) + 7; else if (n == 8) n = in.get(16);
            byte[] code = new byte[n];
            for (int i = 0; i < n; i++) code[i] = (byte) in.get(8);
            Bits b = new Bits(new java.io.ByteArrayInputStream(code));
            int which = lastProgram;
            if ((first & 0x80) != 0) { which = number(b); if (which == 0) { programs.clear(); filters.clear(); } else which--; }
            if (which < 0 || which > programs.size() || programs.size() > 1024) throw new IOException("RAR: filtru greșit");
            lastProgram = which;
            boolean fresh = which == programs.size();
            if (fresh) programs.add(new int[]{-1, 0});
            int[] prog = programs.get(which);
            long start = number(b) & 0xffffffffL;
            if ((first & 0x40) != 0) start += 258;
            if ((first & 0x20) != 0) prog[1] = number(b);
            int channels = 0, shift = 0;
            if ((first & 0x10) != 0) { int m = b.get(7); for (int i = 0; i < 7; i++) if ((m & 1 << i) != 0) { int v = number(b); if (i == 0) channels = v; else if (i == 1) shift = v; } }
            if (fresh) {
                int size = number(b);
                if (size <= 0 || size >= 0x10000) throw new IOException("RAR: filtru greșit");
                byte[] vm = new byte[size];
                for (int i = 0; i < size; i++) vm[i] = (byte) b.get(8);
                CRC32 c = new CRC32(); c.update(vm, 0, size);
                switch ((int) c.getValue()) { case 0xad576887: prog[0] = 1; break; case 0x3cd7e57e: prog[0] = 2; break; case 0x0e06077d: prog[0] = 0; break; case 0x1c2c5dc8: prog[0] = 4; break; case 0xbc85e701: prog[0] = 5; break; default: prog[0] = 9; }
            }
            Filter f = new Filter();
            f.type = prog[0]; f.channels = channels; f.shift = shift; f.start = pos + start; f.len = prog[1];
            if (f.len < 0 || f.len > 0x400000 || start > win.length || (f.type == 0 || f.type == 5) && (channels < 1 || channels > 1024)) throw new IOException("RAR: filtru greșit");
            if (filters.size() > 8192) throw new IOException("RAR: prea multe filtre");
            if (f.len > 0) filters.add(f);
        }

        private static int number(Bits b) throws IOException {
            switch (b.get(2)) {
                case 0: return b.get(4);
                case 1: { int v = b.get(8); return v >= 16 ? v : 0xffffff00 | v << 4 | b.get(4); }
                case 2: return b.get(16);
                default: return b.get(16) << 16 | b.get(16);
            }
        }
    }
}
