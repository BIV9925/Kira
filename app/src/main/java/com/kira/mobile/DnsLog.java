package com.kira.mobile;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 2.6.0 Kira Pro: "where does each app talk to". While Kira's web filter runs and the user turned this on, every DNS
 * question is attributed to the app that asked (Android tells a VPN app the owner of a connection, Android 10+).
 * Only domain names and counters are kept, only on the phone (app-private file), for 7 days; nothing is sent anywhere.
 * Limits: works only while Kira's filter is the active VPN (not together with NordVPN), not with "DNS privat" on,
 * and apps with their own encrypted DNS (some browsers) do not ask through the filter.
 */
final class DnsLog {
    static final class Entry { String domain; int count, blocked; long first, last; }

    private static final long KEEP_MS = 7L * 24 * 3600 * 1000;
    private static final int MAX_APPS = 400, MAX_DOMAINS = 300;
    private static DnsLog instance;

    private final File file;
    private final Map<Integer, Map<String, Entry>> data = new HashMap<Integer, Map<String, Entry>>();
    private long dirtySince;

    static synchronized DnsLog get(Context c) {
        if (instance == null) instance = new DnsLog(c.getApplicationContext());
        return instance;
    }

    private DnsLog(Context c) {
        file = new File(c.getFilesDir(), "dns_per_app.json");
        load();
    }

    synchronized void record(int uid, String domain, boolean blocked) {
        if (uid < 0 || domain == null) return;
        Map<String, Entry> m = data.get(uid);
        if (m == null) {
            if (data.size() >= MAX_APPS) return;
            m = new HashMap<String, Entry>(); data.put(uid, m);
        }
        Entry e = m.get(domain);
        long now = System.currentTimeMillis();
        if (e == null) {
            if (m.size() >= MAX_DOMAINS) return;
            e = new Entry(); e.domain = domain; e.first = now; m.put(domain, e);
        }
        e.count++; e.last = now;
        if (blocked) e.blocked++;
        if (dirtySince == 0) dirtySince = now;
        if (now - dirtySince > 30_000) save();
    }

    /** Domains of one app, most used first. */
    synchronized List<Entry> forUid(int uid) {
        List<Entry> l = new ArrayList<Entry>();
        Map<String, Entry> m = data.get(uid);
        if (m != null) l.addAll(m.values());
        Collections.sort(l, new Comparator<Entry>() { @Override public int compare(Entry a, Entry b) { return b.count - a.count; } });
        return l;
    }

    synchronized int domainCount(int uid) { Map<String, Entry> m = data.get(uid); return m == null ? 0 : m.size(); }

    synchronized boolean isEmpty() { return data.isEmpty(); }

    synchronized void clear() { data.clear(); file.delete(); dirtySince = 0; }

    synchronized void save() {
        dirtySince = 0;
        long cut = System.currentTimeMillis() - KEEP_MS;
        JSONObject root = new JSONObject();
        try {
            for (Map.Entry<Integer, Map<String, Entry>> a : data.entrySet()) {
                JSONArray arr = new JSONArray();
                for (Entry e : a.getValue().values()) {
                    if (e.last < cut) continue;
                    arr.put(new JSONArray().put(e.domain).put(e.count).put(e.blocked).put(e.first).put(e.last));
                }
                if (arr.length() > 0) root.put(String.valueOf(a.getKey()), arr);
            }
            File tmp = new File(file.getPath() + ".tmp");
            try (FileOutputStream o = new FileOutputStream(tmp)) { o.write(root.toString().getBytes(StandardCharsets.UTF_8)); }
            if (!tmp.renameTo(file)) tmp.delete();
        } catch (Exception ignored) {}
    }

    private void load() {
        if (!file.isFile()) return;
        try (FileInputStream in = new FileInputStream(file)) {
            byte[] b = new byte[(int) Math.min(file.length(), 8L * 1024 * 1024)];
            int n = 0, r;
            while (n < b.length && (r = in.read(b, n, b.length - n)) > 0) n += r;
            JSONObject root = new JSONObject(new String(b, 0, n, StandardCharsets.UTF_8));
            long cut = System.currentTimeMillis() - KEEP_MS;
            java.util.Iterator<String> keys = root.keys();
            while (keys.hasNext()) {
                String k = keys.next();
                JSONArray arr = root.optJSONArray(k);
                if (arr == null) continue;
                Map<String, Entry> m = new HashMap<String, Entry>();
                for (int i = 0; i < arr.length(); i++) {
                    JSONArray x = arr.optJSONArray(i);
                    if (x == null || x.optLong(4) < cut) continue;
                    Entry e = new Entry();
                    e.domain = x.optString(0); e.count = x.optInt(1); e.blocked = x.optInt(2); e.first = x.optLong(3); e.last = x.optLong(4);
                    m.put(e.domain, e);
                }
                if (!m.isEmpty()) data.put(Integer.parseInt(k), m);
            }
        } catch (Exception ignored) {}
    }
}
