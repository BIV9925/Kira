package com.kira.mobile;

import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * 3.0.0: reads QR codes from a picture that is already in memory. Written for Kira after ISO/IEC 18004 (versions 1-40, all correction
 * levels, damaged, rotated, tilted, mirrored and light-on-dark codes), so that no library, camera or internet is needed.
 * It only returns the text inside; it never opens, saves or downloads anything. Pure Java, covered by the offline tests.
 */
final class QrDecoder {
    private QrDecoder() {}

    /** @param lum brightness of every pixel (0-255), row by row. @return the texts of the codes found, without repeats */
    static List<String> decode(byte[] lum, int w, int h) {
        List<String> out = new ArrayList<String>();
        if (w < 21 || h < 21 || lum.length < (long) w * h) return out;
        int[] integral = integral(lum, w, h);
        int big = Math.max(w, h);
        int[] windows = {big / 8, big / 24, 0, big / 3};
        for (int k = 0; k < windows.length; k++) {
            boolean[] black = windows[k] == 0 ? global(lum) : adaptive(lum, integral, w, h, Math.max(8, windows[k]));
            for (int inv = 0; inv < 2; inv++) {
                if (inv == 1) for (int i = 0; i < black.length; i++) black[i] = !black[i];
                for (String s : find(black, w, h)) if (!out.contains(s)) out.add(s);
            }
            if (!out.isEmpty()) return out;
        }
        return out;
    }

    // ------------------------------------------------------------------ black and white

    private static int[] integral(byte[] lum, int w, int h) {
        int[] s = new int[(w + 1) * (h + 1)];         // may wrap on huge pictures: only differences are used, and those fit
        for (int y = 0; y < h; y++) {
            int row = 0;
            for (int x = 0; x < w; x++) { row += lum[y * w + x] & 0xff; s[(y + 1) * (w + 1) + x + 1] = s[y * (w + 1) + x + 1] + row; }
        }
        return s;
    }

    /** Darker than the area around it: works with shadows and gradients. */
    private static boolean[] adaptive(byte[] lum, int[] s, int w, int h, int r) {
        boolean[] b = new boolean[w * h];
        for (int y = 0; y < h; y++) {
            int y0 = Math.max(0, y - r), y1 = Math.min(h, y + r + 1);
            for (int x = 0; x < w; x++) {
                int x0 = Math.max(0, x - r), x1 = Math.min(w, x + r + 1);
                int sum = s[y1 * (w + 1) + x1] - s[y0 * (w + 1) + x1] - s[y1 * (w + 1) + x0] + s[y0 * (w + 1) + x0];
                b[y * w + x] = (lum[y * w + x] & 0xff) * (long) (x1 - x0) * (y1 - y0) * 100 < sum * 96L;
            }
        }
        return b;
    }

    /** One limit for the whole picture (Otsu). */
    private static boolean[] global(byte[] lum) {
        int[] hist = new int[256];
        for (byte v : lum) hist[v & 0xff]++;
        double total = lum.length, sum = 0, sumB = 0, wB = 0, best = -1;
        for (int i = 0; i < 256; i++) sum += (double) i * hist[i];
        int limit = 128;
        for (int i = 0; i < 256; i++) {
            wB += hist[i];
            if (wB == 0 || wB == total) continue;
            sumB += (double) i * hist[i];
            double d = sumB / wB - (sum - sumB) / (total - wB), var = wB * (total - wB) * d * d;
            if (var > best) { best = var; limit = i; }
        }
        boolean[] b = new boolean[lum.length];
        for (int i = 0; i < b.length; i++) b[i] = (lum[i] & 0xff) <= limit;
        return b;
    }

    // ------------------------------------------------------------------ the three corner squares

    private static final class Corner {
        double x, y, size; int hits = 1;
        Corner(double x, double y, double size) { this.x = x; this.y = y; this.size = size; }
    }

    private static List<String> find(boolean[] b, int w, int h) {
        List<Corner> all = corners(b, w, h);
        Collections.sort(all, (p, q) -> q.hits - p.hits);
        if (all.size() > 24) all = new ArrayList<Corner>(all.subList(0, 24));
        List<double[]> triples = new ArrayList<double[]>();      // {badness, i, j, k}
        for (int i = 0; i < all.size(); i++) for (int j = i + 1; j < all.size(); j++) for (int k = j + 1; k < all.size(); k++) {
            double s = badness(all.get(i), all.get(j), all.get(k));
            if (s < 1.2) triples.add(new double[]{s, i, j, k});
        }
        Collections.sort(triples, (p, q) -> Double.compare(p[0], q[0]));
        List<String> out = new ArrayList<String>();
        boolean[] used = new boolean[all.size()];
        int tries = 0;
        for (double[] t : triples) {
            int i = (int) t[1], j = (int) t[2], k = (int) t[3];
            if (used[i] || used[j] || used[k]) continue;
            if (++tries > 60) break;
            String s = read(b, w, h, all.get(i), all.get(j), all.get(k));
            if (s == null) continue;
            used[i] = used[j] = used[k] = true;
            if (!out.contains(s)) out.add(s);
            if (out.size() >= 8) break;
        }
        return out;
    }

    private static double dist(Corner a, Corner b) { return Math.hypot(a.x - b.x, a.y - b.y); }

    /** 0 = a perfect half square with equal corners. */
    private static double badness(Corner a, Corner b, Corner c) {
        double max = Math.max(a.size, Math.max(b.size, c.size)), min = Math.min(a.size, Math.min(b.size, c.size));
        if (max > 2 * min) return 9;
        double[] d = {dist(a, b), dist(b, c), dist(a, c)};
        Arrays.sort(d);
        if (d[0] < 10 * min) return 9;
        return (d[1] - d[0]) / d[1] + Math.abs(d[2] - Math.hypot(d[0], d[1])) / d[2] * 2 + (max - min) / max / 2;
    }

    private static List<Corner> corners(boolean[] b, int w, int h) {
        List<Corner> out = new ArrayList<Corner>();
        int[] run = new int[5];
        int step = Math.max(1, Math.min(3, h / 500));
        for (int y = 0; y < h; y += step) {
            Arrays.fill(run, 0);
            int state = 0;
            for (int x = 0; x <= w; x++) {
                boolean dark = x < w && b[y * w + x];
                if (dark == ((state & 1) == 0) && x < w) { run[state]++; continue; }
                if (state == 0 && run[0] == 0) continue;                       // still light before the first dark pixel
                if (state < 4) { state++; run[state] = 1; if (x == w) break; continue; }
                if (ratio(run)) {
                    double cx = x - run[4] - run[3] - run[2] / 2.0;
                    Corner c = confirm(b, w, h, cx, y, run);
                    if (c != null) merge(out, c);
                }
                run[0] = run[2]; run[1] = run[3]; run[2] = run[4]; run[3] = 1; run[4] = 0; state = 3;
            }
        }
        return out;
    }

    private static boolean ratio(int[] r) {
        int total = 0;
        for (int i = 0; i < 5; i++) { if (r[i] == 0) return false; total += r[i]; }
        if (total < 7) return false;
        double m = total / 7.0, tol = m * 0.7;
        return Math.abs(r[0] - m) < tol && Math.abs(r[1] - m) < tol && Math.abs(r[2] - 3 * m) < 3 * tol && Math.abs(r[3] - m) < tol && Math.abs(r[4] - m) < tol;
    }

    /** The same dark-light-dark-light-dark steps must be seen from top to bottom and again from left to right. */
    private static Corner confirm(boolean[] b, int w, int h, double cx, int cy, int[] first) {
        int total = first[0] + first[1] + first[2] + first[3] + first[4];
        double[] v = cross(b, w, h, (int) cx, cy, 0, 1, total);
        if (v == null) return null;
        double[] g = cross(b, w, h, (int) cx, (int) (cy + v[0]), 1, 0, total);
        if (g == null) return null;
        double x = (int) cx + g[0], y = cy + v[0];
        if (Math.max(v[1], g[1]) > 1.9 * Math.min(v[1], g[1])) return null;
        return new Corner(x + 0.5, y + 0.5, (v[1] + g[1]) / 14);
    }

    /** @return {offset of the middle, total length} or null */
    private static double[] cross(boolean[] b, int w, int h, int x, int y, int dx, int dy, int expect) {
        int[] r = new int[5];
        if (x < 0 || y < 0 || x >= w || y >= h || !b[y * w + x]) return null;
        int back = 0, fwd = 1;
        int px = x, py = y;
        for (int s = 2; s >= 0; s--) {
            boolean dark = (s & 1) == 0;
            while (px >= 0 && py >= 0 && b[py * w + px] == dark && r[s] <= expect) { r[s]++; px -= dx; py -= dy; back++; }
            if (r[s] == 0) return null;
        }
        int mid = r[2];
        px = x + dx; py = y + dy;
        int after = 0;
        for (int s = 2; s < 5; s++) {
            boolean dark = (s & 1) == 0;
            while (px < w && py < h && b[py * w + px] == dark && r[s] <= 2 * expect) { r[s]++; if (s == 2) after++; px += dx; py += dy; fwd++; }
            if (r[s] == 0) return null;
        }
        if (!ratio(r)) return null;
        return new double[]{(after - (mid - 1)) / 2.0, back + fwd - 1};
    }

    private static void merge(List<Corner> l, Corner c) {
        for (Corner o : l) if (Math.abs(o.x - c.x) < 2.5 * o.size && Math.abs(o.y - c.y) < 2.5 * o.size && c.size < 1.6 * o.size && o.size < 1.6 * c.size) {
            o.x = (o.x * o.hits + c.x) / (o.hits + 1); o.y = (o.y * o.hits + c.y) / (o.hits + 1); o.size = (o.size * o.hits + c.size) / (o.hits + 1); o.hits++;
            return;
        }
        l.add(c);
    }

    // ------------------------------------------------------------------ from the picture to the grid

    private static String read(boolean[] b, int w, int h, Corner p, Corner q, Corner r) {
        // the corner opposite to the longest side is top left
        double pq = dist(p, q), qr = dist(q, r), pr = dist(p, r);
        Corner tl, x1, x2;
        if (qr >= pq && qr >= pr) { tl = p; x1 = q; x2 = r; } else if (pr >= pq && pr >= qr) { tl = q; x1 = p; x2 = r; } else { tl = r; x1 = p; x2 = q; }
        if ((x1.x - tl.x) * (x2.y - tl.y) - (x1.y - tl.y) * (x2.x - tl.x) < 0) { Corner t = x1; x1 = x2; x2 = t; }
        Corner tr = x1, bl = x2;
        // the size of a module is measured along the sides: on a rotated code the horizontal runs are longer than the module
        double a1 = along(b, w, h, tl, tr), a2 = along(b, w, h, tl, bl);
        double size = a1 > 0 && a2 > 0 ? (a1 + a2) / 2 : (tl.size + tr.size + bl.size) / 3;
        if (size < 0.8) return null;
        int guess = (int) Math.round((dist(tl, tr) / (a1 > 0 ? a1 : size) + dist(tl, bl) / (a2 > 0 ? a2 : size)) / 2) + 7;
        int near = Math.max(1, Math.min(40, (int) Math.round((guess - 17) / 4.0)));
        int[] order = {0, 1, -1, 2, -2, 3, -3};
        for (int o : order) {
            int version = near + o;
            if (version < 1 || version > 40 || Math.abs(o) > 1 && version < 7) continue;
            int n = version * 4 + 17;
            double[] ux = {(tr.x - tl.x) / (n - 7), (tr.y - tl.y) / (n - 7)}, uy = {(bl.x - tl.x) / (n - 7), (bl.y - tl.y) / (n - 7)};
            double ex = tr.x + bl.x - tl.x, ey = tr.y + bl.y - tl.y;
            List<double[]> fourth = new ArrayList<double[]>();        // {picture x, picture y, grid position}
            if (version >= 2) {
                double[] al = alignment(b, w, h, ex - 3 * (ux[0] + uy[0]), ey - 3 * (ux[1] + uy[1]), ux, uy, Math.min(14, 5 + n / 12));
                if (al != null) fourth.add(new double[]{al[0], al[1], n - 6.5});
            }
            fourth.add(new double[]{ex, ey, n - 3.5});
            for (double[] f : fourth) {
                double[] t = perspective(new double[]{3.5, 3.5, n - 3.5, 3.5, f[2], f[2], 3.5, n - 3.5}, new double[]{tl.x, tl.y, tr.x, tr.y, f[0], f[1], bl.x, bl.y});
                if (t == null) continue;
                boolean[][] m = sample(b, w, h, t, n);
                if (m == null || timing(m, n) < 0.72) continue;
                String s = grid(m, version);
                if (s == null) s = grid(turned(m, n), version);       // seen in a mirror
                if (s != null) return s;
            }
        }
        return null;
    }

    /** Module size measured through a corner square in the direction of another one (dark-light-dark, 7 modules in all). */
    private static double along(boolean[] b, int w, int h, Corner from, Corner to) {
        double d = dist(from, to);
        if (d < 1) return -1;
        double dx = (to.x - from.x) / d, dy = (to.y - from.y) / d, s = half(b, w, h, from, dx, dy) + half(b, w, h, from, -dx, -dy), t = half(b, w, h, to, dx, dy) + half(b, w, h, to, -dx, -dy);
        return s > 0 && t > 0 && s < 1.5 * t && t < 1.5 * s ? (s + t) / 14 : s > 0 ? s / 7 : t > 0 ? t / 7 : -1;
    }

    private static double half(boolean[] b, int w, int h, Corner c, double dx, double dy) {
        int state = 0;
        for (double k = 0; k < 12 * c.size; k += 0.25) {
            int x = (int) (c.x + dx * k), y = (int) (c.y + dy * k);
            boolean dark = x >= 0 && y >= 0 && x < w && y < h && b[y * w + x];
            if (dark == (state == 1)) { if (++state == 3) return k; }
        }
        return -1e6;
    }

    /** Looks for the small square near the fourth corner: compares a 5×5 pattern at every place around the expected one. */
    private static double[] alignment(boolean[] b, int w, int h, double cx, double cy, double[] ux, double[] uy, int reach) {
        double best = 21.5; double sx = 0, sy = 0; int n = 0;
        for (double i = -reach; i <= reach; i += 0.25) for (double j = -reach; j <= reach; j += 0.25) {
            double x = cx + ux[0] * i + uy[0] * j, y = cy + ux[1] * i + uy[1] * j;
            int ok = 0, seen = 0;
            for (int r = -2; r <= 2 && ok + 25 - seen >= best; r++) for (int c = -2; c <= 2; c++) {
                int px = (int) (x + ux[0] * c + uy[0] * r), py = (int) (y + ux[1] * c + uy[1] * r);
                seen++;
                if (px < 0 || py < 0 || px >= w || py >= h) continue;
                if (b[py * w + px] == (Math.max(Math.abs(r), Math.abs(c)) != 1)) ok++;
            }
            double score = ok - (i * i + j * j) * 0.004;                    // of two equal ones, the nearer
            if (ok < 22) continue;
            if (score > best + 0.75) { best = score; sx = x; sy = y; n = 1; }
            else if (n > 0 && score > best - 0.75 && Math.hypot(sx / n - x, sy / n - y) < 1.2 * Math.hypot(ux[0], ux[1])) { sx += x; sy += y; n++; }
        }
        return n == 0 ? null : new double[]{sx / n, sy / n};
    }

    /** Coefficients of the perspective that takes 4 grid points to 4 picture points. */
    private static double[] perspective(double[] g, double[] p) {
        double[][] a = new double[8][9];
        for (int i = 0; i < 4; i++) {
            double x = g[2 * i], y = g[2 * i + 1], u = p[2 * i], v = p[2 * i + 1];
            a[2 * i] = new double[]{x, y, 1, 0, 0, 0, -u * x, -u * y, u};
            a[2 * i + 1] = new double[]{0, 0, 0, x, y, 1, -v * x, -v * y, v};
        }
        for (int c = 0; c < 8; c++) {
            int piv = c;
            for (int r = c + 1; r < 8; r++) if (Math.abs(a[r][c]) > Math.abs(a[piv][c])) piv = r;
            if (Math.abs(a[piv][c]) < 1e-9) return null;
            double[] t = a[c]; a[c] = a[piv]; a[piv] = t;
            for (int r = 0; r < 8; r++) if (r != c) {
                double f = a[r][c] / a[c][c];
                if (f != 0) for (int k = c; k < 9; k++) a[r][k] -= f * a[c][k];
            }
        }
        double[] out = new double[8];
        for (int i = 0; i < 8; i++) out[i] = a[i][8] / a[i][i];
        return out;
    }

    private static boolean[][] sample(boolean[] b, int w, int h, double[] t, int n) {
        boolean[][] m = new boolean[n][n];
        int outside = 0;
        double[][] spots = {{0, 0}, {-0.2, -0.2}, {0.2, -0.2}, {-0.2, 0.2}, {0.2, 0.2}};
        for (int r = 0; r < n; r++) for (int c = 0; c < n; c++) {
            int dark = 0;
            for (double[] s : spots) {
                double x = c + 0.5 + s[0], y = r + 0.5 + s[1], d = t[6] * x + t[7] * y + 1;
                int px = (int) Math.floor((t[0] * x + t[1] * y + t[2]) / d), py = (int) Math.floor((t[3] * x + t[4] * y + t[5]) / d);
                if (px < 0 || py < 0 || px >= w || py >= h) { outside++; continue; }
                if (b[py * w + px]) dark++;
            }
            m[r][c] = dark >= 3;
        }
        return outside > n * n / 2 ? null : m;
    }

    /** Share of the two dotted lines between the corners that is as expected. */
    private static double timing(boolean[][] m, int n) {
        int ok = 0, all = 0;
        for (int i = 8; i < n - 8; i++) { all += 2; if (m[6][i] == (i % 2 == 0)) ok++; if (m[i][6] == (i % 2 == 0)) ok++; }
        return (double) ok / all;
    }

    private static boolean[][] turned(boolean[][] m, int n) {
        boolean[][] t = new boolean[n][n];
        for (int r = 0; r < n; r++) for (int c = 0; c < n; c++) t[c][r] = m[r][c];
        return t;
    }

    // ------------------------------------------------------------------ from the grid to the bytes

    /** Correction bytes per block and number of blocks, for levels L, M, Q, H and versions 1-40 (ISO/IEC 18004, table 9). */
    private static final int[][] ECC = {
        {7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
        {10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28},
        {13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
        {17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30}};
    private static final int[][] BLOCKS = {
        {1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25},
        {1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49},
        {1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68},
        {1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81}};

    /** Level (0 = L, 1 = M, 2 = Q, 3 = H) and mask, from the two copies of the format bits; null when both are too damaged. */
    private static int[] format(boolean[][] m, int n) {
        int a = 0, b = 0;
        for (int i = 0; i <= 5; i++) a = a << 1 | bit(m[8][i]);
        a = a << 1 | bit(m[8][7]); a = a << 1 | bit(m[8][8]); a = a << 1 | bit(m[7][8]);
        for (int i = 5; i >= 0; i--) a = a << 1 | bit(m[i][8]);
        for (int i = n - 1; i >= n - 7; i--) b = b << 1 | bit(m[i][8]);
        for (int i = n - 8; i < n; i++) b = b << 1 | bit(m[8][i]);
        int best = 4, found = -1;
        for (int d = 0; d < 32; d++) {
            int r = d;
            for (int i = 0; i < 10; i++) r = r << 1 ^ (r >> 9) * 0x537;
            int code = (d << 10 | r) ^ 0x5412, k = Math.min(Integer.bitCount(code ^ a), Integer.bitCount(code ^ b));
            if (k < best) { best = k; found = d; }
        }
        return found < 0 ? null : new int[]{new int[]{1, 0, 3, 2}[found >> 3], found & 7};
    }

    private static int bit(boolean b) { return b ? 1 : 0; }

    private static String grid(boolean[][] m, int version) {
        int n = version * 4 + 17;
        int[] f = format(m, n);
        if (f == null) return null;
        boolean[][] fixed = fixed(version, n);
        int blocks = BLOCKS[f[0]][version - 1], ecc = ECC[f[0]][version - 1], raw = 0;
        for (boolean[] row : fixed) for (boolean x : row) if (!x) raw++;
        raw /= 8;
        byte[] all = new byte[raw];
        int at = 0;
        for (int right = n - 1; right >= 1; right -= 2) {
            if (right == 6) right = 5;
            for (int v = 0; v < n; v++) for (int j = 0; j < 2; j++) {
                int c = right - j, r = ((right + 1) & 2) == 0 ? n - 1 - v : v;
                if (fixed[r][c] || at >= raw * 8) continue;
                if (m[r][c] ^ mask(f[1], r, c)) all[at >> 3] |= (byte) (0x80 >> (at & 7));
                at++;
            }
        }
        // the blocks are mixed byte by byte; the last ones may be one byte longer
        int small = blocks - raw % blocks, len = raw / blocks;
        byte[][] part = new byte[blocks][];
        for (int i = 0; i < blocks; i++) part[i] = new byte[len + (i < small ? 0 : 1)];
        int k = 0, data = len - ecc, total = 0;
        for (int i = 0; i <= data; i++) for (int j = 0; j < blocks; j++) if (i < data || j >= small) part[j][i] = all[k++];
        for (int i = 0; i < ecc; i++) for (int j = 0; j < blocks; j++) part[j][part[j].length - ecc + i] = all[k++];
        for (byte[] p : part) { if (!correct(p, ecc)) return null; total += p.length - ecc; }
        byte[] text = new byte[total];
        k = 0;
        for (byte[] p : part) { System.arraycopy(p, 0, text, k, p.length - ecc); k += p.length - ecc; }
        return text(text, version);
    }

    private static boolean mask(int id, int r, int c) {
        switch (id) {
            case 0: return (r + c) % 2 == 0;
            case 1: return r % 2 == 0;
            case 2: return c % 3 == 0;
            case 3: return (r + c) % 3 == 0;
            case 4: return (r / 2 + c / 3) % 2 == 0;
            case 5: return r * c % 2 + r * c % 3 == 0;
            case 6: return (r * c % 2 + r * c % 3) % 2 == 0;
            default: return ((r + c) % 2 + r * c % 3) % 2 == 0;
        }
    }

    /** Modules that do not carry text: corners, dotted lines, small squares, format and version bits. */
    private static boolean[][] fixed(int version, int n) {
        boolean[][] x = new boolean[n][n];
        for (int r = 0; r < n; r++) for (int c = 0; c < n; c++)
            x[r][c] = r == 6 || c == 6 || r < 9 && c < 9 || r < 9 && c >= n - 8 || r >= n - 8 && c < 9;
        if (version >= 2) {
            int count = version / 7 + 2, step = version == 32 ? 26 : (version * 4 + count * 2 + 1) / (count * 2 - 2) * 2;
            int[] pos = new int[count];
            pos[0] = 6;
            for (int i = count - 1, p = n - 7; i >= 1; i--, p -= step) pos[i] = p;
            for (int i = 0; i < count; i++) for (int j = 0; j < count; j++) {
                if (i == 0 && j == 0 || i == 0 && j == count - 1 || i == count - 1 && j == 0) continue;
                for (int r = -2; r <= 2; r++) for (int c = -2; c <= 2; c++) x[pos[i] + r][pos[j] + c] = true;
            }
        }
        if (version >= 7) for (int i = 0; i < 6; i++) for (int j = 0; j < 3; j++) x[i][n - 11 + j] = x[n - 11 + j][i] = true;
        return x;
    }

    // ------------------------------------------------------------------ Reed-Solomon

    private static final int[] EXP = new int[512], LOG = new int[256];
    static {
        for (int i = 0, x = 1; i < 255; i++) { EXP[i] = EXP[i + 255] = x; LOG[x] = i; x <<= 1; if (x > 255) x ^= 0x11d; }
    }
    private static int mul(int a, int b) { return a == 0 || b == 0 ? 0 : EXP[LOG[a] + LOG[b]]; }
    private static int inv(int a) { return EXP[255 - LOG[a]]; }

    /** Repairs a block in place. @return false when it is too damaged */
    static boolean correct(byte[] d, int ecc) {
        int[] syn = new int[ecc];
        boolean clean = true;
        for (int i = 0; i < ecc; i++) {
            int s = 0;
            for (byte b : d) s = mul(s, EXP[i]) ^ b & 0xff;
            syn[i] = s;
            clean &= s == 0;
        }
        if (clean) return true;
        // Berlekamp-Massey
        int[] loc = new int[ecc + 1], old = new int[ecc + 1];
        loc[0] = old[0] = 1;
        int errors = 0, gap = 1, last = 1;
        for (int i = 0; i < ecc; i++) {
            int delta = syn[i];
            for (int j = 1; j <= errors; j++) delta ^= mul(loc[j], syn[i - j]);
            if (delta == 0) { gap++; continue; }
            int[] before = loc.clone();
            int k = mul(delta, inv(last));
            for (int j = 0; j + gap <= ecc; j++) loc[j + gap] ^= mul(k, old[j]);
            if (2 * errors <= i) { errors = i + 1 - errors; old = before; last = delta; gap = 1; } else gap++;
        }
        if (errors * 2 > ecc) return false;
        int found = 0;
        int[] where = new int[errors];
        for (int i = 0; i < d.length; i++) {                                   // position counted from the end = power of 2
            int s = 0, x = EXP[(255 - i) % 255];
            for (int j = errors; j >= 0; j--) s = mul(s, x) ^ loc[j];
            if (s == 0) { if (found == errors) return false; where[found++] = i; }
        }
        if (found != errors) return false;
        int[] omega = new int[ecc];
        for (int i = 0; i < ecc; i++) for (int j = 0; j <= Math.min(i, errors); j++) omega[i] ^= mul(syn[i - j], loc[j]);
        for (int p : where) {
            int x = EXP[(255 - p) % 255], num = 0, den = 0;
            for (int j = ecc - 1; j >= 0; j--) num = mul(num, x) ^ omega[j];
            for (int j = 1; j <= errors; j += 2) { int pow = 1; for (int t = 1; t < j; t++) pow = mul(pow, x); den ^= mul(loc[j], pow); }
            if (den == 0) return false;
            d[d.length - 1 - p] ^= (byte) mul(EXP[p % 255], mul(num, inv(den)));
        }
        for (int i = 0; i < ecc; i++) { int s = 0; for (byte b : d) s = mul(s, EXP[i]) ^ b & 0xff; if (s != 0) return false; }
        return true;
    }

    // ------------------------------------------------------------------ from the bytes to the text

    private static final class Bits {
        final byte[] d; int at;
        Bits(byte[] d) { this.d = d; }
        int left() { return d.length * 8 - at; }
        int take(int n) {
            int v = 0;
            for (int i = 0; i < n; i++, at++) v = v << 1 | (at < d.length * 8 ? d[at >> 3] >> (7 - (at & 7)) & 1 : 0);
            return v;
        }
    }

    private static final String ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

    private static String text(byte[] data, int version) {
        Bits b = new Bits(data);
        StringBuilder out = new StringBuilder();
        java.io.ByteArrayOutputStream raw = new java.io.ByteArrayOutputStream();     // byte parts that follow each other are one text
        Charset cs = null;
        int range = version < 10 ? 0 : version < 27 ? 1 : 2;
        while (b.left() >= 4) {
            int mode = b.take(4);
            if (mode != 4) flush(raw, cs, out);
            if (mode == 0) break;
            if (mode == 7) {
                int id = b.take(8);
                if ((id & 0x80) != 0) id = (id & 0x40) == 0 ? (id & 0x3f) << 8 | b.take(8) : (id & 0x1f) << 16 | b.take(16);
                cs = charset(id);
                continue;
            }
            if (mode == 3) { b.take(16); continue; }                              // one of several joined codes: its own part is still shown
            if (mode == 5) continue;
            if (mode == 9) { b.take(8); continue; }
            if (mode != 1 && mode != 2 && mode != 4 && mode != 8) return null;
            int[] bits = mode == 1 ? new int[]{10, 12, 14} : mode == 2 ? new int[]{9, 11, 13} : mode == 4 ? new int[]{8, 16, 16} : new int[]{8, 10, 12};
            int count = b.take(bits[range]);
            long need = mode == 1 ? count / 3 * 10L + new int[]{0, 4, 7}[count % 3] : mode == 2 ? count / 2 * 11L + count % 2 * 6 : mode == 4 ? count * 8L : count * 13L;
            if (need > b.left()) return null;
            if (mode == 1) {
                for (; count >= 3; count -= 3) digits(out, b.take(10), 3);
                if (count == 2) digits(out, b.take(7), 2); else if (count == 1) digits(out, b.take(4), 1);
            } else if (mode == 2) {
                for (; count >= 2; count -= 2) { int v = b.take(11); if (v >= 45 * 45) return null; out.append(ALNUM.charAt(v / 45)).append(ALNUM.charAt(v % 45)); }
                if (count == 1) { int v = b.take(6); if (v >= 45) return null; out.append(ALNUM.charAt(v)); }
            } else if (mode == 4) {
                for (int i = 0; i < count; i++) raw.write(b.take(8));
            } else {
                byte[] sj = new byte[count * 2];
                for (int i = 0; i < count; i++) {
                    int v = b.take(13), c = v / 0xc0 << 8 | v % 0xc0;
                    c += c < 0x1f00 ? 0x8140 : 0xc140;
                    sj[2 * i] = (byte) (c >> 8); sj[2 * i + 1] = (byte) c;
                }
                out.append(new String(sj, named("Shift_JIS")));
            }
        }
        flush(raw, cs, out);
        return out.length() == 0 ? null : out.toString();
    }

    private static void digits(StringBuilder out, int v, int n) {
        String s = String.valueOf(v);
        for (int i = s.length(); i < n; i++) out.append('0');
        out.append(s);
    }

    private static void flush(java.io.ByteArrayOutputStream raw, Charset cs, StringBuilder out) {
        if (raw.size() == 0) return;
        byte[] b = raw.toByteArray();
        raw.reset();
        if (cs != null) { out.append(new String(b, cs)); return; }
        try {
            out.append(StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(b)));
        } catch (Exception e) { out.append(new String(b, StandardCharsets.ISO_8859_1)); }
    }

    private static Charset named(String n) { try { return Charset.forName(n); } catch (Exception e) { return StandardCharsets.ISO_8859_1; } }

    private static Charset charset(int eci) {
        if (eci == 26) return StandardCharsets.UTF_8;
        if (eci == 20) return named("Shift_JIS");
        if (eci >= 3 && eci <= 18 && eci != 14) return named("ISO-8859-" + (eci - 2));
        if (eci >= 21 && eci <= 24) return named("windows-125" + (eci - 21 == 0 ? 0 : eci - 21));
        if (eci == 25) return StandardCharsets.UTF_16BE;
        return null;
    }
}
