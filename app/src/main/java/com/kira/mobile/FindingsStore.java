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
        store(c, kind, a);
    }

    /** Same list, some results removed (each keeps its own kind). */
    private static void write(Context c, String kind, List<Verdict> list) {
        JSONArray a = new JSONArray();
        for (Verdict v : list) a.put(v.toJson());
        store(c, kind, a);
    }

    private static void store(Context c, String kind, JSONArray a) {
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

    // ------------------------------------------------------------------ 3.0.0: a threat that is gone leaves every place at once

    /** Changes whenever findings disappear or come back, so that an open page knows it must be drawn again. */
    static volatile int version;

    /**
     * 3.0.4: after an update of Kira the warnings kept from the last scan are checked again with the new rules. Until now a false alarm
     * that was already repaired stayed in the lists until the user scanned all the apps again.
     */
    static void recheckApps(Context c) {
        SharedPreferences pr = Prefs.of(c);
        long now = BuildInfo.versionCode(c);
        if (pr.getLong("findings_version", 0) == now) return;
        AppScanner scanner = new AppScanner(c);
        boolean changed = false;
        for (Verdict old : load(c, "app")) {
            android.content.pm.PackageInfo i = scanner.installed(pkg(old));
            if (i == null) continue;                  // prune() removes the apps that are gone
            Verdict v = scanner.scanInstalled(i);
            if (v.level == Verdict.Level.ERROR) continue;
            updateApp(c, v);
            changed = true;
        }
        ScanCache.get(c).flush();
        pr.edit().putLong("findings_version", now).apply();
        settle(c, changed);
    }

    /** The same place on the phone. */
    private static boolean at(Verdict v, String uri) { return uri != null && uri.equals(v.uri); }

    /** The file at this address was isolated, deleted or moved: its result leaves the lists, the running scans, the USB report and the notifications. */
    static void fileGone(Context c, String uri) {
        if (uri == null) return;
        boolean changed = false;
        // UsbReports takes its own lock and then this one, so it must not be called from inside this one
        synchronized (FindingsStore.class) {
            for (String kind : new String[]{"file", "usb"}) {
                List<Verdict> l = load(c, kind);
                int before = l.size();
                for (int i = l.size() - 1; i >= 0; i--) if (at(l.get(i), uri)) l.remove(i);
                if (l.size() != before) { write(c, kind, l); changed = true; }
            }
        }
        ScanEngine.FILES.removeUri(uri);
        ScanEngine.USB.removeUri(uri);
        changed |= UsbReports.forget(c, uri);
        String path = uri.startsWith("file:") ? android.net.Uri.parse(uri).getPath() : null;
        if (path != null) Notifier.cancel(c, path.hashCode());
        settle(c, changed);
    }

    /** The app is not on the phone any more. */
    static synchronized void appGone(Context c, String pkg) {
        if (pkg == null || pkg.isEmpty()) return;
        boolean changed = false;
        for (String kind : new String[]{"app", "system"}) {
            List<Verdict> l = load(c, kind);
            int before = l.size();
            for (int i = l.size() - 1; i >= 0; i--) if (pkg(l.get(i)).equals(pkg)) l.remove(i);
            if (l.size() != before) { write(c, kind, l); changed = true; }
        }
        ScanEngine.APPS.removePackage(pkg);
        Notifier.cancel(c, pkg.hashCode());
        Notifier.cancel(c, pkg.hashCode() ^ 0x51);
        settle(c, changed);
    }

    /** Counters and the "N threats" notifications follow the lists. */
    private static void settle(Context c, boolean changed) {
        if (!changed) return;
        int apps = 0, files = 0, usb = 0;
        for (Verdict v : load(c, "app")) if (v.isThreat()) apps++;
        for (Verdict v : load(c, "file")) if (v.isThreat()) files++;
        for (Verdict v : load(c, "usb")) if (v.isThreat()) usb++;
        Prefs.of(c).edit().putInt("last_threats", apps).apply();
        if (apps == 0) { Notifier.cancel(c, 9101); Notifier.cancel(c, 9105); }
        if (files == 0) { Notifier.cancel(c, 9102); Notifier.cancel(c, 9106); }
        if (usb == 0) Notifier.cancel(c, 9103);
        version++;
        ScanEngine.changed();
    }

    /** Restored from quarantine: the file is on the phone again, so its result shows again. */
    static void fileBack(Context c, Quarantine.Item it, android.net.Uri where) {
        Verdict v = null;
        try { if (it.verdict != null) v = Verdict.fromJson(new org.json.JSONObject(it.verdict)); } catch (Exception ignored) {}
        if (v == null) {
            v = new Verdict();
            v.target = it.name; v.detail = "restaurat din carantină"; v.sha256 = it.sha256;
            v.add(Verdict.Level.SUSPICIOUS, 60, it.reason == null || it.reason.isEmpty() ? "Fișierul a fost izolat de Kira înainte." : it.reason);
        }
        v.kind = "file"; v.uri = where.toString();
        v.reasons.add("L-ai restaurat din carantină. Kira îl arată în continuare, dar nu îl mai izolează singură.");
        addFile(c, v);
        version++;
        ScanEngine.changed();
    }

    /** Drops the results of files and apps that were removed outside Kira. Cheap when there is nothing to check. */
    static void prune(Context c) {
        for (Verdict v : load(c, "app")) {
            String pkg = pkg(v);
            if (pkg.indexOf('.') > 0 && !installed(c, pkg)) appGone(c, pkg);
        }
        if (!FileWatcher.canRead(c)) return;            // without this access a file that exists also looks missing
        java.io.File base = android.os.Environment.getExternalStorageDirectory();
        for (Verdict v : load(c, "file")) {
            java.io.File f = path(v.uri, base);
            // the parent folder must be there: an ejected card is not a deleted file
            if (f != null && !f.exists() && f.getPath().startsWith(base.getPath() + "/") && base.canRead()) fileGone(c, v.uri);
        }
    }

    /** The path behind a result, when it is known for sure. */
    private static java.io.File path(String uri, java.io.File base) {
        try {
            if (uri == null) return null;
            android.net.Uri u = android.net.Uri.parse(uri);
            if ("file".equals(u.getScheme())) return new java.io.File(u.getPath());
            if (!"com.android.externalstorage.documents".equals(u.getAuthority())) return null;
            String id = android.provider.DocumentsContract.getDocumentId(u);
            return id.startsWith("primary:") ? new java.io.File(base, id.substring(8)) : null;
        } catch (RuntimeException e) { return null; }
    }

    static boolean installed(Context c, String pkg) {
        try { c.getPackageManager().getPackageInfo(pkg, 0); return true; }
        catch (android.content.pm.PackageManager.NameNotFoundException e) { return false; }
        catch (RuntimeException e) { return true; }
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
