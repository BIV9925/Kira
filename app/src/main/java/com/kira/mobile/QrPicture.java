package com.kira.mobile;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Color;
import android.net.Uri;
import java.io.InputStream;
import java.util.List;

/** 3.0.0: a picture chosen or shared by the user → brightness of its pixels, only in memory. Nothing is copied to the storage. */
final class QrPicture {
    private QrPicture() {}

    /** Big enough for a code in the corner of a screenshot, small enough for old phones. */
    private static final int SIDE = 1800;
    /** 3.0.2: the longest side that is searched. Bigger pictures are averaged down while they are read: about 25 MB instead of 140. */
    static final int MAX_SIDE = 2400;

    static synchronized List<String> read(Context c, Uri uri) throws Exception {
        BitmapFactory.Options o = new BitmapFactory.Options();
        o.inJustDecodeBounds = true;
        try (InputStream in = c.getContentResolver().openInputStream(uri)) { BitmapFactory.decodeStream(in, null, o); }
        if (o.outWidth <= 0 || o.outHeight <= 0) throw new IllegalArgumentException("not a picture");
        int fit = 1;
        while (Math.max(o.outWidth, o.outHeight) / (fit * 2) >= SIDE) fit *= 2;
        for (int sample : new int[]{fit * 2, fit}) {               // the smaller one first: faster, and blur and noise disappear
            if (sample > 1 && Math.min(o.outWidth, o.outHeight) / sample < 300 && sample != fit) continue;
            List<String> found = decode(c, uri, sample);
            if (!found.isEmpty() || sample == fit) return found;
        }
        return decode(c, uri, fit);
    }

    private static List<String> decode(Context c, Uri uri, int sample) throws Exception {
        BitmapFactory.Options o = new BitmapFactory.Options();
        o.inSampleSize = sample;
        o.inPreferredConfig = Bitmap.Config.ARGB_8888;
        Bitmap b;
        try (InputStream in = c.getContentResolver().openInputStream(uri)) { b = BitmapFactory.decodeStream(in, null, o); }
        if (b == null) throw new IllegalArgumentException("not a picture");
        int w = b.getWidth(), h = b.getHeight();
        int long0 = Math.max(w, h), nw = w, nh = h;
        if (long0 > MAX_SIDE) { nw = Math.max(1, (int) ((long) w * MAX_SIDE / long0)); nh = Math.max(1, (int) ((long) h * MAX_SIDE / long0)); }
        Shrink lum = new Shrink(w, h, nw, nh);
        int[] row = new int[w];
        for (int y = 0; y < h; y++) {
            b.getPixels(row, 0, w, 0, y, w, 1);
            for (int x = 0; x < w; x++) {
                int p = row[x], a = Color.alpha(p);
                int g = (Color.red(p) * 77 + Color.green(p) * 151 + Color.blue(p) * 28) >> 8;
                row[x] = (g * a + 255 * (255 - a)) / 255;         // transparent = white, as pictures are shown
            }
            lum.row(y, row);
        }
        b.recycle();
        return QrDecoder.decode(lum.done(), nw, nh);
    }
}
