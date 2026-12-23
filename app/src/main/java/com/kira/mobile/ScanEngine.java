package com.kira.mobile;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.net.Uri;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;

import java.io.File;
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
        volatile boolean removed;          // USB: the medium was disconnected during the scan
        volatile String mountPath;
        volatile AppScanner appScanner;      // the scanner at work, so "Oprește" can stop it mid-file
        volatile FileScanner fileScanner;
        private final List<Verdict> findings = new ArrayList<Verdict>();
        Job(String kind) { this.kind = kind; }

        List<Verdict> snapshot() { synchronized (findings) { return new ArrayList<Verdict>(findings); } }
        void add(Verdict v) { synchronized (findings) { findings.add(v); } }
        void clear() { synchronized (findings) { findings.clear(); } }
        void replace(List<Verdict> l) { synchronized (findings) { findings.clear(); findings.addAll(l); } }
        void removeUri(String uri) {
            synchronized (findings) { for (int i = findings.size() - 1; i >= 0; i--) if (uri.equals(findings.get(i).uri)) findings.remove(i); }
        }
        void removePackage(String pkg) {
            synchronized (findings) { for (int i = findings.size() - 1; i >= 0; i--) if (pkg.equals(FindingsStore.pkg(findings.get(i)))) findings.remove(i); }
        }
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

    static final Job APPS = new Job("app"), FILES = new Job("file"), USB = new Job("usb");

    private static final CopyOnWriteArraySet<Listener> LISTENERS = new CopyOnWriteArraySet<Listener>();
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static volatile boolean posted;
    private static Context app;

    static void addListener(Listener l) { LISTENERS.add(l); }
    static void removeListener(Listener l) { LISTENERS.remove(l); }
    /** Id of the volume behind a folder permission ("1234-ABCD:" -> "1234-ABCD"), when the system gave no other id. */
    static String treeVolume(Uri tree) {
        String id = android.provider.DocumentsContract.getTreeDocumentId(tree);
        int i = id.indexOf(':');
        return i > 0 ? id.substring(0, i) : null;
    }

    /** Path of a scanned file relative to its stick/card, from a file or a document address ("1234-ABCD:boot/x"). */
    static String onMedium(Uri uri, File dir) {
        if (dir != null) {
            String p = String.valueOf(uri.getPath()), root = dir.getPath() + "/";
            return p.startsWith(root) ? p.substring(root.length()) : "";
        }
        String id = android.provider.DocumentsContract.getDocumentId(uri);
        return id.substring(id.indexOf(':') + 1);
    }

    static boolean anyRunning() { return APPS.running || FILES.running || USB.running; }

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
                            AutoQuarantine.appFound(c, v, p.packageName);   // 2.6.0: confirmed malware → ask to uninstall right away
                        }
                        changed();
                    }
                    ScanCache.get(c).flush();
                    if (!APPS.cancel) {
                        FindingsStore.save(c, "app", APPS.snapshot());
                        FindingsStore.prune(c);                 // uninstalled while the scan was running: before counting, so that no alert speaks about it
                    }
                    List<Verdict> found = APPS.snapshot();
                    int threats = 0;
                    for (Verdict v : found) if (v.isThreat()) threats++;
                    if (!APPS.cancel) {
                        Prefs.of(c).edit().putInt("last_threats", threats).putInt("last_scan_count", APPS.done)
                            .putLong("last_scan", System.currentTimeMillis()).apply();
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
                    final int[] isolated = new int[1];
                    if (FILES.cancel) fs.cancelled = true;
                    FileScanner.Listener l = new FileScanner.Listener() {
                        @Override public void onProgress(int n, String name) { FILES.done = n; FILES.progress = n + " fișiere · " + name; changed(); }
                        @Override public void onFinding(Verdict v, Uri uri) {
                            v.uri = String.valueOf(uri); v.kind = "file";
                            // 2.6.0: confirmed malware → quarantine at once; 3.0.0: once isolated it is no longer a threat on this list
                            if (AutoQuarantine.fileFound(c, v, uri, false) == AutoQuarantine.ISOLATED) isolated[0]++; else FILES.add(v);
                            if (v.isThreat()) History.add(c, History.DETECTION, v.levelText() + ": " + v.target, firstReason(v), sourcesOf(v));
                            changed();
                        }
                        @Override public boolean cancelled() { return FILES.cancel; }
                    };
                    FileScanner.Summary s = tree == null ? fs.scanFileTree(Environment.getExternalStorageDirectory(), l) : fs.scanTree(tree, l);
                    if (tree == null && !FILES.cancel) FindingsStore.save(c, "file", FILES.snapshot());
                    else FindingsStore.mergeFiles(c, FILES.snapshot());
                    FindingsStore.prune(c);
                    if (!FILES.cancel) Prefs.of(c).edit().putLong("last_files_scan", System.currentTimeMillis()).apply();
                    int left = 0;                               // what is still on the phone: not isolated, not deleted meanwhile
                    for (Verdict v : FILES.snapshot()) if (v.isThreat()) left++;
                    String moved = isolated[0] == 0 ? "" : isolated[0] == 1 ? "un fișier mutat în carantină" : isolated[0] + " fișiere mutate în carantină";
                    if (left > 0) Notifier.threat(c, 9102, "Fișiere periculoase găsite: " + left, "Deschide Kira › Fișiere pentru carantină." + (moved.isEmpty() ? "" : " Deja izolate: " + moved + "."), "files");
                    else if (isolated[0] > 0) Notifier.info(c, 9102, "Kira a izolat malware confirmat", "Scanare terminată: " + moved + ". Nu mai ai nimic de făcut.", "files");
                    FILES.summary = (FILES.cancel ? "Oprită. " : "Gata. ") + s.scanned + " fișiere verificate · " + left + " amenințări · "
                        + s.warnings + " de urmărit" + (moved.isEmpty() ? "" : " · " + moved) + (s.incomplete > 0 ? " · " + s.incomplete + " analizate parțial" : "")
                        + (s.skipped > 0 ? "\nNeverificate: " + s.skipText() : "");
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

    // ------------------------------------------------------------------ USB stick / SD card (2.3.0)

    /** Read-only check of a removable medium: dir (direct access) or tree (permission from the system picker). */
    static boolean startUsb(Context ctx, final File dir, final Uri tree, final String label, String mountPath) {
        final Context c = ctx.getApplicationContext();
        app = c;
        synchronized (USB) { if (USB.running) return false; USB.running = true; USB.cancel = false; }
        USB.clear(); USB.done = 0; USB.total = 0; USB.removed = false; USB.mountPath = mountPath != null ? mountPath : tree != null ? treeVolume(tree) : null;
        final String name = label == null || label.isEmpty() ? "mediul extern" : "„" + label + "”";
        USB.progress = "Pornesc verificarea pentru " + name + "…";
        GuardService.start(c);
        changed();
        Workers.FILES.execute(new Runnable() {
            @Override public void run() {
                try {
                    List<String> dirs = new ArrayList<String>(), files = new ArrayList<String>();
                    UsbGuard.rootNames(c, dir, tree, dirs, files);
                    final boolean install = UsbHeuristics.installMedium(dirs, files);
                    final int[] normal = new int[1];
                    Verdict root = UsbHeuristics.rootCheck(dirs, files);
                    if (root != null) { USB.add(root); if (root.isThreat()) History.add(c, History.DETECTION, root.levelText() + ": " + name, firstReason(root), null); }
                    FileScanner fs = new FileScanner(c);
                    USB.fileScanner = fs;
                    if (USB.cancel) fs.cancelled = true;
                    FileScanner.Listener l = new FileScanner.Listener() {
                        @Override public void onProgress(int n, String file) { USB.done = n; USB.progress = name + ": " + n + " fișiere · " + file; changed(); }
                        @Override public void onFinding(Verdict v, Uri uri) {
                            if (install && UsbHeuristics.normalSystemFile(v, onMedium(uri, dir))) { normal[0]++; return; }   // 2.8.0: boot modules of an install card
                            v.uri = String.valueOf(uri); v.kind = "file"; USB.add(v);
                            if (v.isThreat()) History.add(c, History.DETECTION, v.levelText() + ": " + v.target, firstReason(v), sourcesOf(v));
                            changed();
                        }
                        @Override public boolean cancelled() { return USB.cancel; }
                    };
                    FileScanner.Summary s = dir != null ? fs.scanFileTree(dir, l) : fs.scanTree(tree, l);
                    if (USB.removed) s.markRemoved();
                    int threats = s.threats + (root != null && root.isThreat() ? 1 : 0);
                    if (threats > 0) Notifier.threat(c, 9103, "Probleme pe " + name + ": " + threats, "Deschide Kira › Fișiere › Stick USB / card SD. Nu deschide fișierele marcate.", "files");
                    List<Verdict> found = USB.snapshot();
                    int warnings = 0;
                    for (Verdict v : found) if (v.level == Verdict.Level.INFO) warnings++;
                    String head = USB.removed ? "ANALIZĂ PARȚIALĂ: " + name + " a fost scos în timpul verificării. "
                        : USB.cancel ? "Oprită (analiză parțială). " : "Gata: " + name + ". ";
                    String skips = s.skipText();
                    USB.summary = head + s.scanned + " fișiere verificate · " + threats + " amenințări · " + warnings + " de urmărit"
                        + (s.incomplete > 0 ? " · " + s.incomplete + " analizate parțial" : "")
                        + (skips.isEmpty() ? "" : "\nNeverificate: " + skips);
                    UsbReports.Report rep = new UsbReports.Report();
                    rep.label = label == null || label.isEmpty() ? "Mediu extern" : label;
                    rep.path = USB.mountPath; rep.time = System.currentTimeMillis();
                    rep.scanned = s.scanned; rep.threats = threats; rep.warnings = warnings; rep.normal = normal[0];
                    rep.unchecked = skips; rep.partial = USB.removed || USB.cancel || s.incomplete > 0;
                    rep.findings.addAll(found);
                    UsbReports.add(c, rep, USB.removed);
                    History.add(c, History.SCAN, "Verificare stick/card " + name, USB.summary, null);
                } catch (Throwable t) {
                    USB.summary = USB.removed ? "Mediul a fost scos în timpul verificării: analiză parțială." : "Verificarea s-a oprit din cauza unei erori. Încearcă din nou.";
                } finally {
                    USB.fileScanner = null;
                    USB.running = false; USB.progress = "";
                    changed();
                }
            }
        });
        return true;
    }

    /** The medium at this path was disconnected: stop its check, the report says "partial". */
    static void mediaRemoved(String path) {
        if (!USB.running) return;
        String p = USB.mountPath;
        if (path == null || p == null || UsbHeuristics.sameMedium(p, path)) { USB.removed = true; cancel(USB); }
    }

    static void cancel(Job j) {
        j.cancel = true;
        AppScanner a = j.appScanner; if (a != null) a.cancelled = true;
        FileScanner f = j.fileScanner; if (f != null) f.cancelled = true;
        changed();
    }

    static void stopAll() { cancel(APPS); cancel(FILES); cancel(USB); }

    static String firstReason(Verdict v) { return v.reasons.isEmpty() ? "" : v.reasons.get(0); }

    static String sourcesOf(Verdict v) {
        StringBuilder b = new StringBuilder();
        for (String x : v.sources) { if (b.length() > 0) b.append(", "); b.append(x); }
        return b.length() == 0 ? null : b.toString();
    }
}
