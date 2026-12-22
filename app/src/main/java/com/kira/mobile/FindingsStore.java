package com.kira.mobile;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;

import java.util.ArrayList;
import java.util.List;

/** Remembers the results of the last app scan and the last file scan, so the dashboard can show them. */
final class FindingsStore {
    private FindingsStore() {}
    private static SharedPreferences p(Context c) { return c.getApplicationContext().getSharedPreferences("kira_findings", Context.MODE_PRIVATE); }

    static synchronized void save(Context c, String kind, List<Verdict> list) {
        JSONArray a = new JSONArray();
        for (Verdict v : list) { v.kind = kind; a.put(v.toJson()); }
        p(c).edit().putString(kind, a.toString()).apply();
    }

    static synchronized void addApp(Context c, Verdict v) {
        List<Verdict> l = load(c, "app");
        for (int i = l.size() - 1; i >= 0; i--) if (pkg(l.get(i)).equals(pkg(v))) l.remove(i);
        l.add(v);
        save(c, "app", l);
    }

    /** Package name of an app result (the detail is "package  vVersion"). */
    static String pkg(Verdict v) { String d = String.valueOf(v.detail); int i = d.indexOf(' '); return i < 0 ? d : d.substring(0, i); }

    /** 2.9.0: an app checked again after an update: its older result (another version) no longer counts. */
    static synchronized void updateApp(Context c, Verdict v) {
        if (v.level != Verdict.Level.CLEAN) { addApp(c, v); return; }
        List<Verdict> l = load(c, "app");
        boolean changed = false;
        for (int i = l.size() - 1; i >= 0; i--) if (pkg(l.get(i)).equals(pkg(v))) { l.remove(i); changed = true; }
        if (changed) save(c, "app", l);
    }

    /** 2.9.0: results of a scan that did not cover the whole storage (stopped, or one folder): the older results of files it did not reach stay. */
    static synchronized void mergeFiles(Context c, List<Verdict> found) {
        List<Verdict> out = new ArrayList<Verdict>(found);
        java.util.Set<String> seen = new java.util.HashSet<String>();
        for (Verdict v : found) seen.add(String.valueOf(v.uri));
        for (Verdict v : load(c, "file")) {
            if (!seen.add(String.valueOf(v.uri)) && v.uri != null) continue;
            if (v.uri != null && v.uri.startsWith("file:") && !new java.io.File(String.valueOf(android.net.Uri.parse(v.uri).getPath())).exists()) continue;
            out.add(v);
        }
        save(c, "file", out);
    }

    static synchronized void addFile(Context c, Verdict v) {
        List<Verdict> l = load(c, "file");
        for (int i = l.size() - 1; i >= 0; i--) if (String.valueOf(l.get(i).uri).equals(String.valueOf(v.uri))) l.remove(i);
        l.add(0, v);
        while (l.size() > 200) l.remove(l.size() - 1);
        save(c, "file", l);
    }

    static synchronized void remove(Context c, Verdict v) {
        List<Verdict> l = load(c, v.kind);
        for (int i = l.size() - 1; i >= 0; i--)
            if (l.get(i).target.equals(v.target) && String.valueOf(l.get(i).detail).equals(String.valueOf(v.detail))) l.remove(i);
        save(c, v.kind, l);
    }

    static synchronized List<Verdict> load(Context c, String kind) {
        List<Verdict> out = new ArrayList<Verdict>();
        try {
            JSONArray a = new JSONArray(p(c).getString(kind, "[]"));
            for (int i = 0; i < a.length(); i++) out.add(Verdict.fromJson(a.getJSONObject(i)));
        } catch (Exception ignored) {}
        return out;
    }

    static List<Verdict> all(Context c) {
        List<Verdict> out = load(c, "app");
        out.addAll(load(c, "file"));
        out.addAll(load(c, "usb"));
        out.addAll(load(c, "system"));   // 2.7.0 system check (firmware, preinstalled apps)
        return out;
    }

    static List<Verdict> threats(Context c) {
        List<Verdict> out = new ArrayList<Verdict>();
        for (Verdict v : all(c)) if (v.isThreat()) out.add(v);
        return out;
    }

    static int warnings(Context c) {
        int n = 0;
        for (Verdict v : all(c)) if (v.level == Verdict.Level.INFO) n++;
        return n;
    }
}
