package com.kira.mobile;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.net.Uri;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArraySet;

/**
 * Runs the long scans outside the screen. A scan keeps going when the user switches tabs or leaves Kira:
 * it lives in its own worker thread ("room"), and {@link GuardService} keeps the process alive with a
 * notification while it runs. Screens only read the state kept here.
 */
final class ScanEngine {
    private ScanEngine() {}

    static final class Job {
        final String kind;
        volatile boolean running, cancel;
        volatile String progress = "";
        volatile String summary;          // last result text, null if never run in this process
        volatile int done, total;
        volatile AppScanner appScanner;      // the scanner at work, so "Oprește" can stop it mid-file
        volatile FileScanner fileScanner;
        private final List<Verdict> findings = new ArrayList<Verdict>();
        Job(String kind) { this.kind = kind; }

        List<Verdict> snapshot() { synchronized (findings) { return new ArrayList<Verdict>(findings); } }
        void add(Verdict v) { synchronized (findings) { findings.add(v); } }
        void clear() { synchronized (findings) { findings.clear(); } }
        void replace(List<Verdict> l) { synchronized (findings) { findings.clear(); findings.addAll(l); } }
        void removeTarget(Verdict v) {
            synchronized (findings) {
                for (int i = findings.size() - 1; i >= 0; i--) {
                    Verdict x = findings.get(i);
                    if (x == v || (String.valueOf(x.target).equals(v.target) && String.valueOf(x.detail).equals(String.valueOf(v.detail)))) findings.remove(i);
                }
            }
        }
    }

    interface Listener { void onScanChanged(); }

    static final Job APPS = new Job("app"), FILES = new Job("file");

    private static final CopyOnWriteArraySet<Listener> LISTENERS = new CopyOnWriteArraySet<Listener>();
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static volatile boolean posted;
    private static Context app;

    static void addListener(Listener l) { LISTENERS.add(l); }
    static void removeListener(Listener l) { LISTENERS.remove(l); }
    static boolean anyRunning() { return APPS.running || FILES.running; }

    /** Tells the screen and the notification that something changed (at most ~8 times a second). */
    static void changed() {
        if (posted) return;
        posted = true;
        MAIN.postDelayed(new Runnable() {
            @Override public void run() {
                posted = false;
                for (Listener l : LISTENERS) { try { l.onScanChanged(); } catch (Throwable ignored) {} }
                if (app != null) GuardService.update(app);
            }
        }, 120);
    }

    static String summaryText(int scanned, List<Verdict> findings, String what) {
        int threats = 0, info = 0;
        for (Verdict v : findings) { if (v.isThreat()) threats++; else if (v.level == Verdict.Level.INFO) info++; }
        return scanned + " " + what + " verificate · " + threats + " amenințări · " + info + " de urmărit";
    }

    // ------------------------------------------------------------------ apps

    static boolean startApps(Context ctx, final boolean includeSystem) {
        final Context c = ctx.getApplicationContext();
        app = c;
        synchronized (APPS) { if (APPS.running) return false; APPS.running = true; APPS.cancel = false; }
        APPS.clear(); APPS.done = 0; APPS.total = 0; APPS.progress = "Pregătesc lista de aplicații…";
        GuardService.start(c);
        changed();
        Workers.APPS.execute(new Runnable() {
            @Override public void run() {
                try {
                    AppScanner s = new AppScanner(c);
                    APPS.appScanner = s;
                    if (APPS.cancel) s.cancelled = true;
                    List<PackageInfo> apps = s.installedApps(includeSystem);
                    APPS.total = apps.size();
                    for (PackageInfo p : apps) {
                        if (APPS.cancel) break;
                        APPS.done++;
                        APPS.progress = APPS.done + " / " + APPS.total + " · " + p.packageName;
                        Verdict v;
                        try { v = s.scanInstalled(p); }
                        catch (Throwable e) {
                            v = new Verdict(); v.target = p.packageName; v.detail = p.packageName; v.level = Verdict.Level.ERROR;
                            v.reasons.add("Nu a putut fi scanată: " + e.getClass().getSimpleName());
                        }
                        if (APPS.cancel) break;
                        if (v.level != Verdict.Level.CLEAN) {
                            APPS.add(v);
                            if (v.isThreat()) History.add(c, History.DETECTION, v.levelText() + ": " + v.target, firstReason(v), sourcesOf(v));
                        }
                        changed();
                    }
                    ScanCache.get(c).flush();
                    List<Verdict> found = APPS.snapshot();
                    int threats = 0;
                    for (Verdict v : found) if (v.isThreat()) threats++;
                    if (!APPS.cancel) {
                        Prefs.of(c).edit().putInt("last_threats", threats).putInt("last_scan_count", APPS.done)
                            .putLong("last_scan", System.currentTimeMillis()).apply();
                        FindingsStore.save(c, "app", found);
                        if (threats > 0) Notifier.threat(c, 9101, "Scanare terminată: " + threats + (threats == 1 ? " amenințare" : " amenințări"),
                            "Deschide Kira › Aplicații pentru detalii.", "apps");
                    }
                    APPS.summary = (APPS.cancel ? "Oprită. " : "") + summaryText(APPS.done, found, "aplicații");
                    History.add(c, History.SCAN, "Scanare aplicații" + (APPS.cancel ? " (oprită)" : ""), APPS.summary, null);
                } catch (Throwable t) {
                    APPS.summary = "Scanarea s-a oprit din cauza unei erori. Încearcă din nou.";
                } finally {
                    APPS.appScanner = null;
                    APPS.running = false; APPS.progress = "";
                    changed();
                }
            }
        });
        return true;
    }

    // ------------------------------------------------------------------ files

    /** tree == null: the whole internal storage (needs all-files access). */
    static boolean startFiles(Context ctx, final Uri tree) {
        final Context c = ctx.getApplicationContext();
        app = c;
        synchronized (FILES) { if (FILES.running) return false; FILES.running = true; FILES.cancel = false; }
        FILES.clear(); FILES.done = 0; FILES.total = 0; FILES.progress = "Pornesc scanarea fișierelor…";
        GuardService.start(c);
        changed();
        Workers.FILES.execute(new Runnable() {
            @Override public void run() {
                try {
                    FileScanner fs = new FileScanner(c);
                    FILES.fileScanner = fs;
                    if (FILES.cancel) fs.cancelled = true;
                    FileScanner.Listener l = new FileScanner.Listener() {
                        @Override public void onProgress(int n, String name) { FILES.done = n; FILES.progress = n + " fișiere · " + name; changed(); }
                        @Override public void onFinding(Verdict v, Uri uri) {
                            v.uri = String.valueOf(uri); v.kind = "file"; FILES.add(v);
                            if (v.isThreat()) History.add(c, History.DETECTION, v.levelText() + ": " + v.target, firstReason(v), sourcesOf(v));
                            changed();
                        }
                        @Override public boolean cancelled() { return FILES.cancel; }
                    };
                    FileScanner.Summary s = tree == null ? fs.scanFileTree(Environment.getExternalStorageDirectory(), l) : fs.scanTree(tree, l);
                    FindingsStore.save(c, "file", FILES.snapshot());
                    if (s.threats > 0) {
                        Prefs.of(c).edit().putInt("last_threats", Prefs.of(c).getInt("last_threats", 0) + s.threats).apply();
                        Notifier.threat(c, 9102, "Fișiere periculoase găsite: " + s.threats, "Deschide Kira › Fișiere pentru carantină.", "files");
                    }
                    FILES.summary = (FILES.cancel ? "Oprită. " : "Gata. ") + s.scanned + " fișiere verificate · " + s.threats + " amenințări · "
                        + s.warnings + " de urmărit" + (s.skipped > 0 ? " · " + s.skipped + " omise (prea mari / inaccesibile)" : "");
                    History.add(c, History.SCAN, "Scanare fișiere" + (FILES.cancel ? " (oprită)" : ""), FILES.summary, null);
                } catch (Throwable t) {
                    FILES.summary = "Scanarea s-a oprit din cauza unei erori. Încearcă din nou.";
                } finally {
                    FILES.fileScanner = null;
                    FILES.running = false; FILES.progress = "";
                    changed();
                }
            }
        });
        return true;
    }

    static void cancel(Job j) {
        j.cancel = true;
        AppScanner a = j.appScanner; if (a != null) a.cancelled = true;
        FileScanner f = j.fileScanner; if (f != null) f.cancelled = true;
        changed();
    }

    static void stopAll() { cancel(APPS); cancel(FILES); }

    static String firstReason(Verdict v) { return v.reasons.isEmpty() ? "" : v.reasons.get(0); }

    static String sourcesOf(Verdict v) {
        StringBuilder b = new StringBuilder();
        for (String x : v.sources) { if (b.length() > 0) b.append(", "); b.append(x); }
        return b.length() == 0 ? null : b.toString();
    }
}
