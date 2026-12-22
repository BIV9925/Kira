package com.kira.mobile;

import android.content.Context;
import android.content.SharedPreferences;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Remembers what Kira already found inside each installed app version, so unchanged apps are not re-read.
 * 2.1.4: kept in memory and written to a private file in batches, from the worker thread. Until 2.1.3 it was a
 * SharedPreferences file rewritten after every app; Android makes the screen wait for those writes
 * (on pause, when a service starts), which froze Kira during long scans on some phones.
 */
final class ScanCache {
    private static ScanCache instance;
    private final File file;
    /** Oldest entry first (insertion order), so that the clean-up in {@link #flush} drops the oldest ones. */
    private final Map<String, String> map = new LinkedHashMap<String, String>();
    private int unsaved;

    static synchronized ScanCache get(Context c) {
        if (instance == null) instance = new ScanCache(c.getApplicationContext());
        return instance;
    }

    private ScanCache(Context c) {
        file = new File(c.getFilesDir(), "scan_cache.tsv");
        if (file.isFile()) {
            try (BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(file), StandardCharsets.UTF_8))) {
                String line;
                while ((line = r.readLine()) != null) {
                    int t = line.indexOf('\t');
                    if (t > 0) map.put(line.substring(0, t), line.substring(t + 1));
                }
            } catch (Exception ignored) {}
        } else {
            // one-time move from the old SharedPreferences cache
            try {
                SharedPreferences old = c.getSharedPreferences("kira_scan_cache", Context.MODE_PRIVATE);
                for (Map.Entry<String, ?> e : old.getAll().entrySet()) if (e.getValue() instanceof String) map.put(e.getKey(), (String) e.getValue());
                unsaved = map.size();
                flush();
                c.deleteSharedPreferences("kira_scan_cache");
            } catch (Throwable ignored) {}
        }
    }

    synchronized String get(String key) { return map.get(key); }

    synchronized void put(String key, String value) {
        map.remove(key);        // written again = newest
        map.put(key, value);
        if (++unsaved >= 50) flush();
    }

    /** Forgets every cached result (after a Knowledge Pack changes the rules). */
    synchronized void clear() { map.clear(); unsaved = 1; flush(); }

    /** Writes pending entries (atomic: temporary file + rename). Call from a worker thread. */
    synchronized void flush() {
        if (unsaved == 0) return;
        if (map.size() > 3000) {            // old app versions pile up: keep the newest part
            int drop = map.size() - 2000;
            java.util.Iterator<String> it = map.keySet().iterator();
            while (drop-- > 0 && it.hasNext()) { it.next(); it.remove(); }
        }
        File tmp = new File(file.getPath() + ".tmp");
        try (Writer w = new OutputStreamWriter(new FileOutputStream(tmp), StandardCharsets.UTF_8)) {
            for (Map.Entry<String, String> e : map.entrySet()) w.write(e.getKey() + "\t" + e.getValue().replace('\n', ' ') + "\n");
        } catch (Exception e) { tmp.delete(); return; }
        if (tmp.renameTo(file)) unsaved = 0;
    }
}
