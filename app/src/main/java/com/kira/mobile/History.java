package com.kira.mobile;

import android.content.Context;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Local history of scans, detections and actions (quarantine, restore, updates), with date, reason and source.
 * Stored only in Kira's private folder; never sent anywhere; the user can erase it from Settings.
 * Link checks are NOT recorded (they could reveal what the user reads).
 */
final class History {
    static final String SCAN = "scan", DETECTION = "detect", AUTO = "auto", ACTION = "action", UPDATE = "update", VANISHED = "vanished";
    private static final int KEEP = 500;
    private History() {}

    static final class Entry {
        long time; String type, title, detail, source;
    }

    private static File file(Context c) { return new File(c.getApplicationContext().getFilesDir(), "history.jsonl"); }

    static synchronized void add(Context c, String type, String title, String detail, String source) {
        try {
            JSONObject o = new JSONObject();
            o.put("t", System.currentTimeMillis()); o.put("y", type); o.put("n", title);
            if (detail != null) o.put("d", detail);
            if (source != null) o.put("s", source);
            File f = file(c);
            try (Writer w = new OutputStreamWriter(new FileOutputStream(f, true), StandardCharsets.UTF_8)) { w.write(o.toString() + "\n"); }
            if (f.length() > 400 * 1024) trim(c);
        } catch (Throwable ignored) {}
    }

    /** Newest first. */
    static synchronized List<Entry> list(Context c, int max) {
        List<Entry> out = new ArrayList<Entry>();
        File f = file(c);
        if (!f.isFile()) return out;
        try (BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(f), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) {
                try {
                    JSONObject o = new JSONObject(line);
                    Entry e = new Entry();
                    e.time = o.optLong("t"); e.type = o.optString("y"); e.title = o.optString("n");
                    e.detail = o.optString("d", null); e.source = o.optString("s", null);
                    out.add(e);
                } catch (Throwable ignored) {}
            }
        } catch (Throwable ignored) {}
        Collections.reverse(out);
        return out.size() > max ? new ArrayList<Entry>(out.subList(0, max)) : out;
    }

    static synchronized void clear(Context c) { file(c).delete(); }

    private static void trim(Context c) {
        List<Entry> keep = list(c, KEEP);
        Collections.reverse(keep);
        File f = file(c), tmp = new File(f.getPath() + ".tmp");
        try (Writer w = new OutputStreamWriter(new FileOutputStream(tmp), StandardCharsets.UTF_8)) {
            for (Entry e : keep) {
                JSONObject o = new JSONObject();
                o.put("t", e.time); o.put("y", e.type); o.put("n", e.title);
                if (e.detail != null) o.put("d", e.detail);
                if (e.source != null) o.put("s", e.source);
                w.write(o.toString() + "\n");
            }
        } catch (Throwable e) { tmp.delete(); return; }
        tmp.renameTo(f);
    }
}
