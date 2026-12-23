package com.kira.mobile;

import android.Manifest;
import android.content.Context;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.os.FileObserver;
import android.os.Handler;
import android.os.HandlerThread;

import java.io.File;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Automatic check of new files, of any type, as soon as they finish arriving in the usual places:
 * browser downloads, WhatsApp, Telegram, Bluetooth, Documents. Nothing leaves the phone.
 * Needs "access to all files"; without it Android does not let any app see these folders.
 */
final class FileWatcher {
    /** Folders watched, relative to the internal storage. Subfolders are included. */
    static final String[] ROOTS = {
        "Download", "Documents", "Bluetooth", "Telegram",
        "Android/media/com.whatsapp/WhatsApp/Media", "Android/media/com.whatsapp.w4b/WhatsApp Business/Media", "WhatsApp/Media",
        "Android/media/org.telegram.messenger", "Android/media/org.thunderdog.challegram",
        "Movies/Telegram", "Pictures/Telegram", "Music/Telegram",
    };
    private static final int MAX_DIRS = 400, MAX_DEPTH = 4;
    private static final int MASK = FileObserver.CLOSE_WRITE | FileObserver.MOVED_TO | FileObserver.CREATE
        | FileObserver.DELETE_SELF | FileObserver.MOVE_SELF | FileObserver.DELETE | FileObserver.MOVED_FROM;

    private final Context c;
    private final Map<String, FileObserver> observers = new HashMap<String, FileObserver>();
    private final Map<String, Long> recent = new HashMap<String, Long>();   // path|size|mtime -> time scanned
    private HandlerThread thread;
    private volatile Handler handler;
    private FileScanner scanner;
    private android.database.ContentObserver mediaObserver;
    private final java.util.Set<String> inFlight = new java.util.HashSet<String>();
    private long lastSweepSec;
    private static final long SWEEP_EVERY_MS = 2 * 60 * 1000L;

    FileWatcher(Context c) { this.c = c.getApplicationContext(); }

    static boolean canRead(Context c) {
        if (Build.VERSION.SDK_INT >= 30) return Environment.isExternalStorageManager();
        return c.checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED;
    }

    static List<File> rootDirs() {
        File base = Environment.getExternalStorageDirectory();
        List<File> out = new ArrayList<File>();
        for (String r : ROOTS) { File f = new File(base, r); if (f.isDirectory()) out.add(f); }
        return out;
    }

    synchronized void start() {
        if (thread != null) return;
        thread = new HandlerThread("kira-watch-events", android.os.Process.THREAD_PRIORITY_BACKGROUND);
        thread.start();
        handler = new Handler(thread.getLooper());
        handler.post(new Runnable() { @Override public void run() { for (File r : rootDirs()) watchTree(r); } });
        // Android 11+: files written by other apps through the media provider do not always raise
        // folder events. The media database does notice every new download, so Kira also listens to it.
        lastSweepSec = System.currentTimeMillis() / 1000 - 60;
        mediaObserver = new android.database.ContentObserver(handler) {
            @Override public void onChange(boolean selfChange) { requestSweep(); }
        };
        try { c.getContentResolver().registerContentObserver(android.provider.MediaStore.Files.getContentUri("external"), true, mediaObserver); }
        catch (Throwable ignored) { mediaObserver = null; }
        handler.postDelayed(periodic, SWEEP_EVERY_MS);
    }

    private final Runnable periodic = new Runnable() {
        @Override public void run() { sweep(); Handler h = handler; if (h != null) h.postDelayed(this, SWEEP_EVERY_MS); }
    };
    private final Runnable sweepSoon = new Runnable() { @Override public void run() { sweep(); } };

    private final Runnable pruneSoon = new Runnable() { @Override public void run() { try { FindingsStore.prune(c); } catch (Throwable ignored) {} } };

    private void requestSweep() {
        Handler h = handler;
        if (h == null) return;
        h.removeCallbacks(sweepSoon);
        h.postDelayed(sweepSoon, 2000);   // many changes arrive together: one query is enough
    }

    /** Asks the media database which files changed since the last look (cheap, no folder walking). */
    @SuppressWarnings("deprecation")
    private void sweep() {
        long since = lastSweepSec - 5;
        long now = System.currentTimeMillis() / 1000;
        String sel = android.provider.MediaStore.MediaColumns.DATE_MODIFIED + ">=?";
        if (Build.VERSION.SDK_INT >= 29) sel += " AND " + android.provider.MediaStore.MediaColumns.IS_PENDING + "=0";
        try (android.database.Cursor cur = c.getContentResolver().query(android.provider.MediaStore.Files.getContentUri("external"),
                new String[]{android.provider.MediaStore.MediaColumns.DATA, android.provider.MediaStore.MediaColumns.DATE_MODIFIED}, sel,
                new String[]{String.valueOf(since)}, android.provider.MediaStore.MediaColumns.DATE_MODIFIED)) {
            if (cur == null) return;
            int n = 0;
            while (cur.moveToNext()) {
                if (n >= 300) { now = Math.max(lastSweepSec + 1, cur.getLong(1)); requestSweep(); break; }   // many at once: the rest right after
                String path = cur.getString(0);
                if (path == null || path.contains("/Android/data/") || path.contains("/Android/obb/")) continue;
                File f = new File(path);
                if (f.isDirectory() || ignored(f.getName())) continue;
                n++;
                schedule(f, -1, 0);
            }
            lastSweepSec = now;
        } catch (Throwable ignored) {}
    }

    synchronized void stop() {
        if (mediaObserver != null) { try { c.getContentResolver().unregisterContentObserver(mediaObserver); } catch (Throwable ignored) {} mediaObserver = null; }
        for (FileObserver o : observers.values()) { try { o.stopWatching(); } catch (Throwable ignored) {} }
        observers.clear();
        if (thread != null) { thread.quitSafely(); thread = null; handler = null; }
        scanner = null;
    }

    /** Frees what can be rebuilt when Android is short on memory. */
    synchronized void trim() { scanner = null; recent.clear(); }

    private void watchTree(File root) {
        ArrayDeque<Object[]> q = new ArrayDeque<Object[]>();
        q.add(new Object[]{root, 0});
        while (!q.isEmpty()) {
            Object[] e = q.poll();
            File d = (File) e[0]; int depth = (Integer) e[1];
            if (!watchDir(d)) return;
            if (depth >= MAX_DEPTH) continue;
            File[] kids = d.listFiles();
            if (kids == null) continue;
            for (File k : kids) if (k.isDirectory() && !k.getName().startsWith(".")) q.add(new Object[]{k, depth + 1});
        }
    }

    private synchronized boolean watchDir(final File dir) {
        final String path = dir.getAbsolutePath();
        if (observers.containsKey(path)) return true;
        if (observers.size() >= MAX_DIRS) return false;
        @SuppressWarnings("deprecation")
        FileObserver o = new FileObserver(path, MASK) {
            @Override public void onEvent(int event, String name) {
                int ev = event & FileObserver.ALL_EVENTS;
                if (ev == FileObserver.DELETE_SELF || ev == FileObserver.MOVE_SELF) {   // a folder made again with the same name needs a new observer
                    synchronized (FileWatcher.this) { observers.remove(path); }
                    return;
                }
                if (name == null) return;
                final File f = new File(dir, name);
                Handler h = handler;
                if (h == null) return;
                if (ev == FileObserver.DELETE || ev == FileObserver.MOVED_FROM) {      // 3.0.0: a threat deleted from another app leaves the lists
                    h.removeCallbacks(pruneSoon);
                    h.postDelayed(pruneSoon, 1500);
                    return;
                }
                if (ev == FileObserver.CREATE) {
                    // new subfolder (e.g. a new WhatsApp media folder): watch it too
                    h.postDelayed(new Runnable() { @Override public void run() { if (f.isDirectory() && !f.getName().startsWith(".")) watchTree(f); } }, 1000);
                    return;
                }
                if (ignored(name)) {
                    // 2.1.6: a new download moved to the trash (".trashed-…") still exists: check it anyway
                    if (ev == FileObserver.MOVED_TO && trashedCopy(name)) schedule(f, -1, 0, true);
                    return;
                }
                // CLOSE_WRITE / MOVED_TO mean the file is complete: check it at once, before another app can move it
                schedule(f, -1, 0, true);
            }
        };
        o.startWatching();
        observers.put(path, o);
        return true;
    }

    static boolean ignored(String name) {
        String n = name.toLowerCase(java.util.Locale.ROOT);
        return n.startsWith(".") || n.endsWith(".tmp") || n.endsWith(".part") || n.endsWith(".crdownload") || n.endsWith(".download")
            || n.endsWith(".partial") || n.contains(".pending-") || n.contains(".trashed-") || n.endsWith(".nomedia");
    }

    /** A file Android moved to the trash: ".trashed-<time>-name" (it still exists until the trash is emptied). */
    static boolean trashedCopy(String name) { return name.startsWith(".trashed-"); }

    /** "Kira_EICAR_test.txt" from ".trashed-1734567890-Kira_EICAR_test.txt". */
    static String originalName(String name) {
        if (!trashedCopy(name)) return name;
        String rest = name.substring(name.indexOf('-') + 1);
        int dash = rest.indexOf('-');
        return dash > 0 && rest.substring(0, dash).matches("\\d+") ? rest.substring(dash + 1) : rest;
    }

    private void schedule(final File f, final long lastSize, final int attempt) { schedule(f, lastSize, attempt, false); }

    /**
     * Waits until the file stops growing (downloads arrive in pieces), then scans it once.
     * fast: the folder said the file is complete (closed after writing, or renamed into place), so the first
     * check happens after 0.4 s instead of 2.5 s: a security app or a cleaner cannot remove it first as easily.
     */
    private void schedule(final File f, final long lastSize, final int attempt, final boolean fast) {
        Handler h = handler;
        if (h == null) return;
        if (attempt == 0) synchronized (this) { if (!inFlight.add(f.getAbsolutePath())) return; }
        h.postDelayed(new Runnable() {
            @Override public void run() {
                if (!f.isFile()) {
                    synchronized (FileWatcher.this) { inFlight.remove(f.getAbsolutePath()); }
                    vanished(f);
                    return;
                }
                long size = f.length();
                boolean complete = fast && attempt == 0 && size > 0;
                if (!complete && size != lastSize && attempt < 20) { schedule(f, size, attempt + 1, false); return; }
                synchronized (FileWatcher.this) { inFlight.remove(f.getAbsolutePath()); }
                final String key = f.getAbsolutePath() + "|" + size + "|" + f.lastModified();
                synchronized (FileWatcher.this) {
                    Long t = recent.get(key);
                    if (t != null && System.currentTimeMillis() - t < 10 * 60 * 1000L) return;
                    if (recent.size() > 1000) recent.clear();
                    recent.put(key, System.currentTimeMillis());
                }
                Workers.WATCH.execute(new Runnable() { @Override public void run() { scan(f); } });
            }
        }, attempt == 0 ? (fast ? 400 : 2500) : 1500);
    }

    /** A new file disappeared before Kira could read it (deleted by another app, moved or renamed). */
    private void vanished(File f) {
        // 2.1.6: moved to the trash or renamed by the system? Then the content still exists: check that copy.
        final File copy = survivor(f);
        if (copy != null) {
            Workers.WATCH.execute(new Runnable() { @Override public void run() { scan(copy); } });
            return;
        }
        String p = f.getAbsolutePath();
        // Only for real downloads: messaging apps create and rename temporary files all the time.
        if (!(p.contains("/Download") || p.contains("/Bluetooth") || p.contains("/Documents"))) return;
        String n = f.getName();
        Prefs.of(c).edit().putString("watch_last", n + " · dispărut înainte de scanare").apply();
        History.add(c, History.VANISHED, "Fișier dispărut înainte de scanare: " + n,
            "A fost șters, mutat sau redenumit de altă aplicație (de ex. aplicația de securitate a telefonului) în câteva secunde. Locul: " + f.getParent(), null);
        ScanEngine.changed();
    }

    /** Finds the trashed copy of a file that just disappeared (same folder, same original name). */
    static File survivor(File gone) {
        File dir = gone.getParentFile();
        if (dir == null) return null;
        final String name = gone.getName();
        File[] kids = dir.listFiles();
        if (kids == null) return null;
        File best = null;
        for (File k : kids) {
            String n = k.getName();
            if (k.isFile() && trashedCopy(n) && originalName(n).equals(name) && System.currentTimeMillis() - k.lastModified() < 30 * 60 * 1000L
                && (best == null || k.lastModified() > best.lastModified())) best = k;
        }
        return best;
    }

    private void scan(File f) {
        if (!f.isFile()) { if (!trashedCopy(f.getName())) vanished(f); return; }
        try {
            FileScanner fs;
            synchronized (this) { if (scanner == null) scanner = new FileScanner(c); fs = scanner; }
            boolean trashed = trashedCopy(f.getName());
            String shown = originalName(f.getName());
            Verdict v = fs.scanDocument(Uri.fromFile(f), shown, f.length());
            if (v == null) {
                if ("missing".equals(fs.lastError) && !trashed) vanished(f);
                return;
            }
            if (shown.toLowerCase(java.util.Locale.ROOT).endsWith(".apk")) AppWatch.apkArrived(c, f);   // 2.8.0: remember where the app came from
            if (trashed) v.reasons.add("Fișierul fusese mutat la coș (" + f.getName() + ") imediat după descărcare; Kira l-a verificat totuși.");
            Prefs.of(c).edit().putInt("watch_count", Prefs.of(c).getInt("watch_count", 0) + 1)
                .putString("watch_last", shown + " · " + v.levelText()).apply();
            if (v.level == Verdict.Level.CLEAN || v.level == Verdict.Level.ERROR) return;
            v.kind = "file";
            v.uri = Uri.fromFile(f).toString();
            v.detail = f.getParent() + "  ·  " + v.detail;
            int iso = AutoQuarantine.fileFound(c, v, Uri.fromFile(f), true);   // 2.6.0: confirmed malware is isolated at once
            if (iso != AutoQuarantine.ISOLATED) FindingsStore.addFile(c, v);
            History.add(c, History.AUTO, "Verificare automată: " + v.levelText() + " · " + shown, ScanEngine.firstReason(v), ScanEngine.sourcesOf(v));
            ScanEngine.changed();
            if (v.isThreat() && iso == AutoQuarantine.NONE) Notifier.threat(c, f.getAbsolutePath().hashCode(),
                (v.level == Verdict.Level.MALWARE ? "Fișier periculos: " : "Fișier suspect: ") + shown,
                (v.reasons.isEmpty() ? "" : v.reasons.get(0) + " ") + "Atinge pentru carantină.", "files");
        } catch (Throwable ignored) {}
    }

    /** Files changed since a moment in time, in the watched folders (used by the daily scan). */
    static List<File> changedSince(long since, int limit) {
        List<File> out = new ArrayList<File>();
        Set<String> seen = new LinkedHashSet<String>();
        ArrayDeque<Object[]> q = new ArrayDeque<Object[]>();
        for (File r : rootDirs()) q.add(new Object[]{r, 0});
        while (!q.isEmpty() && out.size() < limit) {
            Object[] e = q.poll();
            File d = (File) e[0]; int depth = (Integer) e[1];
            if (!seen.add(d.getAbsolutePath())) continue;
            File[] kids = d.listFiles();
            if (kids == null) continue;
            for (File k : kids) {
                if (k.getName().startsWith(".")) continue;
                if (k.isDirectory()) { if (depth < MAX_DEPTH) q.add(new Object[]{k, depth + 1}); }
                else if (k.lastModified() >= since && !ignored(k.getName())) { out.add(k); if (out.size() >= limit) break; }
            }
        }
        return out;
    }
}
