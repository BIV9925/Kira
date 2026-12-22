package com.kira.mobile;

import java.io.ByteArrayInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.zip.CRC32;

/**
 * 2.8.0: reads 7z archives: LZMA, LZMA2, Deflate, stored, with the usual filters for programs (BCJ, BCJ2, ARM, Delta).
 * Passwords, PPMd and BZip2 are reported, not guessed. Every count and size in the file is checked before it is used.
 */
final class SevenZip extends ArchiveSource {
    private static final int MAX_HEADER = 32 * 1024 * 1024, MAX_ITEMS = 200000;

    private static final class Coder { long id; int ins = 1, outs = 1; byte[] props; }
    private static final class Folder {
        Coder[] coders; int[] bindIn, bindOut, packed; long[] sizes; int totalOut, files = 1; long firstPack;
        int mainOut() { for (int o = 0; o < totalOut; o++) { boolean b = false; for (int x : bindOut) if (x == o) b = true; if (!b) return o; } return 0; }
    }

    private final RandomAccessFile f;
    private byte[] h; private int p;                          // header being read
    private long packPos; private long[] packSizes = new long[0], packStart = new long[0];
    private Folder[] folders = new Folder[0];
    private long[] sizes = new long[0]; private int[] crcs = new int[0]; private boolean[] hasCrc = new boolean[0];
    private String[] names = new String[0]; private boolean[] empty = new boolean[0], emptyFile = new boolean[0];

    private int file = -1, stream = -1, folder = -1, inFolder;
    private InputStream cur; private String folderError;
    private long left; private final CRC32 crc = new CRC32(); private boolean checked;

    SevenZip(RandomAccessFile f) throws IOException {
        this.f = f;
        try { open(); }
        catch (IndexOutOfBoundsException | NegativeArraySizeException e) { close(); throw new IOException("7z: listă de fișiere greșită"); }
        catch (IOException e) { close(); throw e; }
    }

    @Override public void close() throws IOException { f.close(); }

    // ------------------------------------------------------------------ header

    private int u8() throws IOException { if (p >= h.length) throw new EOFException("7z"); return h[p++] & 0xff; }
    private long num() throws IOException {
        int first = u8(), mask = 0x80; long v = 0;
        for (int i = 0; i < 8; i++) {
            if ((first & mask) == 0) return v | (long) (first & mask - 1) << 8 * i;
            v |= (long) u8() << 8 * i;
            mask >>= 1;
        }
        return v;
    }
    private int count() throws IOException { long n = num(); if (n < 0 || n > MAX_ITEMS) throw new IOException("7z: prea multe elemente"); return (int) n; }
    private long size() throws IOException { long n = num(); if (n < 0) throw new IOException("7z: mărime greșită"); return n; }
    private int le32() throws IOException { return u8() | u8() << 8 | u8() << 16 | u8() << 24; }
    private byte[] bytes(long n) throws IOException { if (n < 0 || n > h.length - p) throw new EOFException("7z"); byte[] b = new byte[(int) n]; System.arraycopy(h, p, b, 0, (int) n); p += n; return b; }
    private boolean[] bits(int n) throws IOException { boolean[] r = new boolean[n]; int m = 0, b = 0; for (int i = 0; i < n; i++) { if (m == 0) { b = u8(); m = 0x80; } r[i] = (b & m) != 0; m >>= 1; } return r; }
    private boolean[] optionalBits(int n) throws IOException { if (u8() == 0) return bits(n); boolean[] r = new boolean[n]; java.util.Arrays.fill(r, true); return r; }

    private void open() throws IOException {
        h = new byte[32]; f.seek(0);
        if (f.length() < 32) throw new EOFException("7z");
        f.readFully(h);
        p = 12;
        long off = le32() & 0xffffffffL | (long) le32() << 32, size = le32() & 0xffffffffL | (long) le32() << 32;
        int crc = le32();
        if (size == 0) return;
        if (off < 0 || size < 0 || size > MAX_HEADER) throw new IOException("7z: antet greșit");
        h = all(new Slice(f, 32 + off, size), (int) size, crc, true); p = 0;
        for (int depth = 0; ; depth++) {
            int id = u8();
            if (id == 1) break;
            if (id != 0x17 || depth > 4) throw new IOException("7z: antet necunoscut");
            streams();
            if (folders.length < 1) throw new IOException("7z: antet gol");
            Folder d = folders[0];
            long n = d.sizes[d.mainOut()];
            if (n > MAX_HEADER) throw new IOException("7z: antet prea mare");
            InputStream in = stream(d, d.mainOut(), 0);
            h = all(in, (int) n, hasCrc.length > 0 ? crcs[0] : 0, hasCrc.length > 0 && hasCrc[0]); p = 0;
            folders = new Folder[0]; sizes = new long[0];
        }
        int id = u8();
        if (id == 2) { while (u8() != 0) bytes(num()); id = u8(); }
        if (id == 3) { streams(); id = u8(); }
        if (id == 4) { streams(); id = u8(); }
        if (id == 5) files();
        h = null;
    }

    private static byte[] all(InputStream in, int n, int crc, boolean check) throws IOException {
        byte[] b = new byte[n];
        for (int o = 0, r; o < n; o += r) if ((r = in.read(b, o, n - o)) <= 0) throw new EOFException("7z");
        CRC32 c = new CRC32(); c.update(b, 0, n);
        if (check && (int) c.getValue() != crc) throw new IOException("7z: sumă de control greșită");
        return b;
    }

    private void streams() throws IOException {
        int id = u8();
        if (id == 6) {
            packPos = size();
            int n = count();
            packSizes = new long[n]; packStart = new long[n];
            while ((id = u8()) != 0) {
                if (id == 9) for (int i = 0; i < n; i++) packSizes[i] = size();
                else if (id == 0x0a) { boolean[] d = optionalBits(n); for (boolean x : d) if (x) le32(); }
                else throw new IOException("7z: antet");
            }
            long at = 32 + packPos;
            for (int i = 0; i < n; i++) { packStart[i] = at; at += packSizes[i]; }
            id = u8();
        }
        boolean[] fd = new boolean[0]; int[] fc = new int[0];
        if (id == 7) {
            if (u8() != 0x0b) throw new IOException("7z: antet");
            int n = count();
            if (u8() != 0) throw new Unsupported("listă externă");
            folders = new Folder[n];
            long pack = 0;
            for (int i = 0; i < n; i++) { folders[i] = folder(); folders[i].firstPack = pack; pack += folders[i].packed.length; }
            if (u8() != 0x0c) throw new IOException("7z: antet");
            for (Folder d : folders) for (int i = 0; i < d.totalOut; i++) d.sizes[i] = size();
            fd = new boolean[n]; fc = new int[n];
            while ((id = u8()) != 0) {
                if (id != 0x0a) throw new IOException("7z: antet");
                fd = optionalBits(n);
                for (int i = 0; i < n; i++) if (fd[i]) fc[i] = le32();
            }
            id = u8();
        }
        int total = folders.length;
        if (id == 8) {
            id = u8();
            if (id == 0x0d) { total = 0; for (Folder d : folders) { d.files = count(); total += d.files; if (total > MAX_ITEMS) throw new IOException("7z: prea multe fișiere"); } id = u8(); }
            sizes = new long[total]; crcs = new int[total]; hasCrc = new boolean[total];
            int k = 0;
            for (Folder d : folders) {
                long rest = d.sizes[d.mainOut()];
                for (int i = 0; i < d.files; i++) {
                    if (i == d.files - 1) sizes[k] = rest;
                    else { if (id != 9) throw new IOException("7z: antet"); sizes[k] = size(); rest -= sizes[k]; }
                    if (sizes[k] < 0) throw new IOException("7z: mărimi greșite");
                    k++;
                }
            }
            if (id == 9) id = u8();
            int unknown = 0; k = 0;
            for (int i = 0; i < folders.length; i++) if (folders[i].files != 1 || !fd[i]) unknown += folders[i].files;
            boolean[] got = new boolean[unknown]; int[] val = new int[unknown];
            while (id != 0) {
                if (id != 0x0a) throw new IOException("7z: antet");
                got = optionalBits(unknown);
                for (int i = 0; i < unknown; i++) if (got[i]) val[i] = le32();
                id = u8();
            }
            int u = 0;
            for (int i = 0; i < folders.length; i++) {
                if (folders[i].files == 1 && fd[i]) { hasCrc[k] = true; crcs[k++] = fc[i]; }
                else for (int j = 0; j < folders[i].files; j++, u++, k++) { hasCrc[k] = got[u]; crcs[k] = val[u]; }
            }
            id = u8();
        } else {
            sizes = new long[total]; crcs = fc; hasCrc = fd;
            for (int i = 0; i < total; i++) sizes[i] = folders[i].sizes[folders[i].mainOut()];
        }
        if (id != 0) throw new IOException("7z: antet");
    }

    private Folder folder() throws IOException {
        Folder d = new Folder();
        int n = count();
        if (n < 1 || n > 8) throw new Unsupported("prea multe etape de compresie");
        d.coders = new Coder[n];
        int ins = 0, outs = 0;
        for (int i = 0; i < n; i++) {
            Coder c = d.coders[i] = new Coder();
            int b = u8();
            if ((b & 0xc0) != 0 || (b & 15) > 8) throw new Unsupported("metodă necunoscută");
            for (int k = 0; k < (b & 15); k++) c.id = c.id << 8 | u8();
            if ((b & 0x10) != 0) { c.ins = count(); c.outs = count(); }
            if ((b & 0x20) != 0) c.props = bytes(num());
            if (c.ins > 8 || c.outs != 1) throw new Unsupported("metodă necunoscută");
            ins += c.ins; outs += c.outs;
        }
        d.totalOut = outs; d.sizes = new long[outs];
        int binds = outs - 1, packs = ins - binds;
        if (packs < 1) throw new IOException("7z: antet");
        d.bindIn = new int[binds]; d.bindOut = new int[binds];
        for (int i = 0; i < binds; i++) { d.bindIn[i] = count(); d.bindOut[i] = count(); if (d.bindOut[i] >= outs) throw new IOException("7z: antet"); }
        d.packed = new int[packs];
        if (packs == 1) { for (int i = 0; i < ins; i++) { boolean b = false; for (int x : d.bindIn) if (x == i) b = true; if (!b) { d.packed[0] = i; break; } } }
        else for (int i = 0; i < packs; i++) d.packed[i] = count();
        return d;
    }

    private void files() throws IOException {
        int n = count();
        names = new String[n]; empty = new boolean[n]; emptyFile = new boolean[n];
        while (true) {
            int id = u8();
            if (id == 0) break;
            long size = size(); int end = p + (int) Math.min(size, Integer.MAX_VALUE / 2);
            if (size > h.length - p) throw new EOFException("7z");
            if (id == 0x0e) empty = bits(n);
            else if (id == 0x0f) { int k = 0; for (boolean e : empty) if (e) k++; boolean[] b = bits(k); k = 0; for (int i = 0; i < n; i++) if (empty[i]) emptyFile[i] = b[k++]; }
            else if (id == 0x11) {
                if (u8() != 0) throw new Unsupported("listă externă");
                for (int i = 0; i < n; i++) {
                    int s = p;
                    while (p + 1 < end && (h[p] != 0 || h[p + 1] != 0)) p += 2;
                    names[i] = new String(h, s, p - s, StandardCharsets.UTF_16LE);
                    p += 2;
                }
            }
            p = end;
        }
    }

    // ------------------------------------------------------------------ files, in order

    @Override boolean next() throws IOException {
        if (cur != null && left > 0) { byte[] skip = new byte[32768]; try { while (read(skip) > 0) { } } catch (IOException e) { cur = null; folderError = "date corupte"; } }
        if (++file >= names.length) return false;
        name = names[file] == null ? "fișier " + (file + 1) : names[file].replace('\\', '/');
        directory = empty[file] && !emptyFile[file];
        unreadable = null; left = 0; checked = true;
        if (empty[file]) return true;
        if (++stream >= sizes.length) throw new IOException("7z: listă de fișiere greșită");
        while (folder < 0 || inFolder >= folders[folder].files) {
            if (++folder >= folders.length) throw new IOException("7z: listă de fișiere greșită");
            inFolder = 0; cur = null; folderError = null;
            if (folders[folder].files == 0) continue;
            try { cur = stream(folders[folder], folders[folder].mainOut(), 0); }
            catch (Locked e) { folderError = "protejat cu parolă"; }
            catch (Unsupported e) { folderError = e.getMessage(); }
        }
        inFolder++;
        if (cur == null) { unreadable = folderError == null ? "nu poate fi citit" : folderError; return true; }
        left = sizes[stream]; crc.reset(); checked = false;
        return true;
    }

    @Override int read(byte[] b) throws IOException {
        if (left == 0) {
            if (!checked) { checked = true; if (hasCrc[stream] && (int) crc.getValue() != crcs[stream]) throw new IOException("sumă de control greșită"); }
            return -1;
        }
        int n = cur.read(b, 0, (int) Math.min(b.length, left));
        if (n <= 0) throw new EOFException("7z");
        crc.update(b, 0, n); left -= n;
        return n;
    }

    // ------------------------------------------------------------------ decompression chain

    private InputStream stream(Folder d, int out, int depth) throws IOException {
        if (depth > 8) throw new IOException("7z: antet");
        Coder c = d.coders[out];                             // every coder has exactly one output
        int in = 0;
        for (int i = 0; i < out; i++) in += d.coders[i].ins;
        long size = d.sizes[out];
        if (c.id == 0x06F10701L) throw new Locked();
        InputStream[] src = new InputStream[c.ins];
        for (int k = 0; k < c.ins; k++) src[k] = input(d, in + k, depth);
        InputStream s = src[0];
        int m = (int) c.id;
        if (c.id > 0xffffffffL) throw new Unsupported("metodă necunoscută");
        switch (m) {
            case 0x00: return s;
            case 0x21: return Lzma.lzma2(s, c.props, size);
            case 0x030101: return Lzma.lzma(s, c.props, size);
            case 0x040108: return new java.util.zip.InflaterInputStream(s, new java.util.zip.Inflater(true), 32768);
            case 0x03: return new Delta(s, c.props == null || c.props.length < 1 ? 1 : (c.props[0] & 0xff) + 1);
            case 0x04: case 0x03030103: return new X86(s);
            case 0x07: case 0x03030501: return new Branch(s, 1);
            case 0x08: case 0x03030701: return new Branch(s, 2);
            case 0x0a: return new Branch(s, 3);
            case 0x0303011B: if (c.ins != 4) throw new IOException("7z: BCJ2"); return new Bcj2(src, size);
            case 0x030401: throw new Unsupported("compresie PPMd");
            case 0x040202: throw new Unsupported("compresie BZip2");
            default: throw new Unsupported("metodă de compresie necunoscută");
        }
    }

    private InputStream input(Folder d, int in, int depth) throws IOException {
        for (int i = 0; i < d.bindIn.length; i++) if (d.bindIn[i] == in) return stream(d, d.bindOut[i], depth + 1);
        for (int i = 0; i < d.packed.length; i++) if (d.packed[i] == in) { int k = (int) d.firstPack + i; return new Slice(f, packStart[k], packSizes[k]); }
        throw new IOException("7z: antet");
    }

    /** Reads whole blocks, changes them in place and hands them out. */
    private abstract static class Filter extends InputStream {
        final InputStream in; final byte[] b = new byte[64 * 1024]; int at, done, have; long pos; boolean eof;
        Filter(InputStream in) { this.in = in; }
        /** Converts b[0..n); returns how many bytes are final (the rest wait for more data). */
        abstract int convert(int n, boolean last);
        private boolean fill() throws IOException {
            while (at == done) {
                if (eof && done == have) return false;
                System.arraycopy(b, done, b, 0, have - done);
                have -= done; at = done = 0;
                while (!eof && have < b.length) { int n = in.read(b, have, b.length - have); if (n < 0) eof = true; else have += n; }
                done = eof ? have : 0;
                int k = convert(have, eof);
                if (!eof) done = k;
                pos += done;
            }
            return true;
        }
        @Override public int read() throws IOException { return fill() ? b[at++] & 0xff : -1; }
        @Override public int read(byte[] o, int off, int len) throws IOException {
            if (len == 0) return 0;
            if (!fill()) return -1;
            int n = Math.min(len, done - at);
            System.arraycopy(b, at, o, off, n); at += n;
            return n;
        }
        int le(int i) { return b[i] & 0xff | (b[i + 1] & 0xff) << 8 | (b[i + 2] & 0xff) << 16 | (b[i + 3] & 0xff) << 24; }
        void le(int i, int v) { b[i] = (byte) v; b[i + 1] = (byte) (v >> 8); b[i + 2] = (byte) (v >> 16); b[i + 3] = (byte) (v >> 24); }
    }

    private static final class Delta extends Filter {
        final byte[] hist; int k;
        Delta(InputStream in, int d) { super(in); hist = new byte[d]; }
        @Override int convert(int n, boolean last) { for (int i = 0; i < n; i++) { hist[k] += b[i]; b[i] = hist[k]; if (++k == hist.length) k = 0; } return n; }
    }

    /** ARM (1), ARM Thumb (2), ARM64 (3): relative jumps. */
    private static final class Branch extends Filter {
        final int type;
        Branch(InputStream in, int type) { super(in); this.type = type; }
        @Override int convert(int n, boolean last) {
            int i = 0, base = (int) pos;
            if (type == 2) {
                for (; i + 4 <= n; i += 2) if ((b[i + 1] & 0xf8) == 0xf0 && (b[i + 3] & 0xf8) == 0xf8) {
                    int v = (b[i + 1] & 7) << 19 | (b[i] & 0xff) << 11 | (b[i + 3] & 7) << 8 | b[i + 2] & 0xff;
                    v = (v << 1) - (base + i + 4) >> 1;
                    b[i + 1] = (byte) (0xf0 | v >> 19 & 7); b[i] = (byte) (v >> 11); b[i + 3] = (byte) (0xf8 | v >> 8 & 7); b[i + 2] = (byte) v;
                    i += 2;
                }
                return i;
            }
            for (; i + 4 <= n; i += 4) {
                int v = le(i);
                if (type == 1) { if (b[i + 3] == (byte) 0xeb) le(i, 0xeb000000 | (v << 2) - (base + i + 8) >> 2 & 0xffffff); }
                else if ((v & 0xfc000000) == 0x94000000) le(i, 0x94000000 | v - (base + i >>> 2) & 0x3ffffff);
                else if ((v & 0x9f000000) == 0x90000000) {
                    int a = v >>> 29 & 3 | v >>> 3 & 0x1ffffc;
                    if ((a + 0x20000 & 0x1c0000) == 0) { a -= base + i >>> 12; le(i, v & 0x9000001f | (a & 3) << 29 | (a & 0x3fffc) << 3 | -(a & 0x20000) & 0xe00000); }
                }
            }
            return i;
        }
    }

    /** x86 programs: CALL / JMP addresses. */
    private static final class X86 extends Filter {
        private static final boolean[] OK = {true, true, true, false, true, false, false, false};
        private static final int[] BITS = {0, 1, 2, 2, 3, 3, 3, 3};
        private int mask, prev = -5;
        X86(InputStream in) { super(in); }
        private static boolean edge(byte x) { return x == 0 || x == -1; }
        @Override int convert(int n, boolean last) {
            int i = 0, prevPos = prev;
            for (; i + 5 <= n; i++) {
                if ((b[i] & 0xfe) != 0xe8) continue;
                int gap = i - prevPos;
                if ((gap & ~3) != 0) mask = 0;
                else {
                    mask = mask << gap - 1 & 7;
                    if (mask != 0 && (!OK[mask] || edge(b[i + 4 - BITS[mask]]))) { prevPos = i; mask = mask << 1 | 1; continue; }
                }
                prevPos = i;
                if (edge(b[i + 4])) {
                    int src = le(i + 1), dst;
                    while (true) {
                        dst = src - ((int) pos + i + 5);
                        if (mask == 0) break;
                        int idx = BITS[mask] * 8;
                        if (!edge((byte) (dst >>> 24 - idx))) break;
                        src = dst ^ (1 << 32 - idx) - 1;
                    }
                    dst = dst << 7 >> 7;
                    le(i + 1, dst);
                    i += 4;
                } else mask = mask << 1 | 1;
            }
            prev = prevPos - i;
            return i;
        }
    }

    /** x86 programs, four streams (7-Zip "ultra"). */
    private static final class Bcj2 extends InputStream {
        private final InputStream main, call, jump, rc; private final short[] probs = new short[258];
        private int range = -1, code, prev; private long ip, left; private int pend, value;
        Bcj2(InputStream[] s, long size) throws IOException {
            main = s[0]; call = s[1]; jump = s[2]; rc = s[3]; left = size;
            java.util.Arrays.fill(probs, (short) 1024);
            for (int i = 0; i < 5; i++) code = code << 8 | need(rc);
        }
        private static int need(InputStream s) throws IOException { int b = s.read(); if (b < 0) throw new EOFException("BCJ2"); return b; }
        @Override public int read() throws IOException {
            if (left <= 0) return -1;
            left--;
            if (pend > 0) { int r = value & 0xff; value >>>= 8; pend--; prev = r; ip++; return r; }
            int b = need(main);
            ip++;
            boolean jcc = prev == 0x0f && (b & 0xf0) == 0x80;
            if ((b & 0xfe) == 0xe8 || jcc) {
                int i = b == 0xe8 ? 2 + prev : b == 0xe9 ? 1 : 0, v = probs[i], bound = (range >>> 11) * v;
                boolean one;
                if ((code ^ 0x80000000) < (bound ^ 0x80000000)) { range = bound; probs[i] = (short) (v + (2048 - v >> 5)); one = false; }
                else { range -= bound; code -= bound; probs[i] = (short) (v - (v >> 5)); one = true; }
                if ((range & 0xff000000) == 0) { range <<= 8; if (left > 0 || one) { int x = rc.read(); code = code << 8 | (x < 0 ? 0 : x); } }
                if (one) {
                    InputStream s = b == 0xe8 ? call : jump;
                    value = (need(s) << 24 | need(s) << 16 | need(s) << 8 | need(s)) - (int) (ip + 4);
                    pend = 4;
                }
            }
            prev = b;
            return b;
        }
        @Override public int read(byte[] o, int off, int len) throws IOException {
            int n = 0;
            for (; n < len; n++) { int x = read(); if (x < 0) break; o[off + n] = (byte) x; }
            return n == 0 && len > 0 ? -1 : n;
        }
    }
}
