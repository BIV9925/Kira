package com.kira.mobile;

/** Brightness of a picture, given row by row and averaged down to a smaller size on the way. Same size = unchanged. Pure Java. */
final class Shrink {
    private final int w, h, nw, nh;
    private final byte[] out;
    private final int[] sum, count;
    private int line;

    Shrink(int w, int h, int nw, int nh) {
        this.w = w; this.h = h; this.nw = nw; this.nh = nh;
        out = new byte[nw * nh]; sum = new int[nw]; count = new int[nw];
    }

    /** Rows must come in order, values 0-255. */
    void row(int y, int[] v) {
        int to = (int) ((long) y * nh / h);
        if (to != line) flush(to);
        for (int x = 0; x < w; x++) { int i = (int) ((long) x * nw / w); sum[i] += v[x]; count[i]++; }
    }

    private void flush(int next) {
        for (int i = 0; i < nw; i++) { out[line * nw + i] = (byte) (count[i] == 0 ? 255 : sum[i] / count[i]); sum[i] = 0; count[i] = 0; }
        line = next;
    }

    byte[] done() { flush(line); return out; }
}
