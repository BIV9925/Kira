package com.kira.mobile;

import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageInfo;
import android.content.pm.ServiceInfo;
import android.net.Uri;
import android.os.Build;
import android.os.IBinder;

/**
 * Foreground service with a small, quiet notification. It runs only while a scan is running or while the
 * automatic check of new files is switched on, and it keeps Kira's process alive so that scans are not
 * stopped when the user leaves the app. All the work itself happens in {@link Workers}.
 */
public final class GuardService extends Service {
    static final int NOTIF_ID = 7001;
    static final String ACTION_STOP_SCANS = "com.kira.mobile.STOP_SCANS";
    private static volatile GuardService instance;

    private FileWatcher watcher;
    private BroadcastReceiver pkgReceiver;
    private android.database.ContentObserver accessObserver;   // 2.8.0: who gets Accessibility / notification access
    private long lastNotify;
    private String lastText = "";

    /** Automatic check of new files (needs all-files access). */
    static boolean watchWanted(Context c) { return Prefs.watchFiles(c) && FileWatcher.canRead(c); }
    /** Automatic check of every app right after it is installed or updated. */
    static boolean installWanted(Context c) { return Prefs.installGuard(c); }
    static boolean guardWanted(Context c) { return watchWanted(c) || installWanted(c); }

    /** Starts the service if there is something to do, stops it otherwise. Safe to call from anywhere. */
    static void start(Context c) {
        Context a = c.getApplicationContext();
        if (!ScanEngine.anyRunning() && !guardWanted(a)) { GuardService s = instance; if (s != null) s.stopNow(); return; }
        try { a.startForegroundService(new Intent(a, GuardService.class)); }
        catch (Throwable ignored) { /* Android may refuse from the background: the scan still runs, just without the notification */ }
    }

    static boolean running() { return instance != null; }

    static void update(Context c) {
        GuardService s = instance;
        if (s != null) s.refresh(false);
    }

    @Override public void onCreate() {
        super.onCreate();
        instance = this;
        Notifier.ensureChannels(this);
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP_SCANS.equals(intent.getAction())) ScanEngine.stopAll();
        try {
            if (Build.VERSION.SDK_INT >= 34) startForeground(NOTIF_ID, build(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
            else startForeground(NOTIF_ID, build());
        } catch (Throwable t) {
            stopSelf();
            return START_NOT_STICKY;
        }
        refresh(true);
        return START_STICKY;
    }

    private void refresh(boolean force) {
        if (!ScanEngine.anyRunning() && !guardWanted(this)) { stopNow(); return; }
        syncWatcher();
        Notification n = build();
        String text = String.valueOf(n.extras.getCharSequence(Notification.EXTRA_TEXT));
        long now = System.currentTimeMillis();
        if (!force && text.equals(lastText)) return;
        if (!force && now - lastNotify < 1000 && ScanEngine.anyRunning()) return;   // the notification is updated at most once a second
        lastNotify = now; lastText = text;
        NotificationManager nm = getSystemService(NotificationManager.class);
        try { if (nm != null) nm.notify(NOTIF_ID, n); } catch (Throwable ignored) {}
    }

    private void syncWatcher() {
        boolean want = watchWanted(this);
        if (want && watcher == null) {
            watcher = new FileWatcher(this);
            watcher.start();
        } else if (!want && watcher != null) {
            watcher.stop(); watcher = null;
        }
        boolean wantPkg = guardWanted(this);
        if (wantPkg && pkgReceiver == null) {
            pkgReceiver = new BroadcastReceiver() {
                @Override public void onReceive(final Context c, Intent i) {
                    Uri d = i.getData();
                    if (d == null || i.getBooleanExtra(Intent.EXTRA_REPLACING, false) && Intent.ACTION_PACKAGE_ADDED.equals(i.getAction())) return;
                    final String pkg = d.getSchemeSpecificPart();
                    if (Intent.ACTION_PACKAGE_FULLY_REMOVED.equals(i.getAction())) {      // 3.0.0: uninstalled from anywhere: no longer a threat
                        Workers.WATCH.execute(new Runnable() { @Override public void run() { FindingsStore.appGone(c.getApplicationContext(), pkg); } });
                        return;
                    }
                    Workers.WATCH.execute(new Runnable() { @Override public void run() { checkNewApp(c.getApplicationContext(), pkg); } });
                }
            };
            IntentFilter f = new IntentFilter();
            f.addAction(Intent.ACTION_PACKAGE_ADDED);
            f.addAction(Intent.ACTION_PACKAGE_REPLACED);
            f.addAction(Intent.ACTION_PACKAGE_FULLY_REMOVED);
            f.addDataScheme("package");
            try { registerReceiver(pkgReceiver, f); } catch (Throwable ignored) { pkgReceiver = null; }
            if (accessObserver == null) accessObserver = AppWatch.listen(getApplicationContext());
        } else if (!wantPkg && pkgReceiver != null) {
            try { unregisterReceiver(pkgReceiver); } catch (Throwable ignored) {}
            pkgReceiver = null;
            stopAccess();
        }
    }

    private void stopAccess() {
        if (accessObserver != null) { try { getContentResolver().unregisterContentObserver(accessObserver); } catch (Throwable ignored) {} accessObserver = null; }
    }

    /** An app was just installed or updated: check it right away instead of waiting for the periodic job. */
    static void checkNewApp(Context c, String pkg) {
        if (pkg == null || pkg.equals(c.getPackageName())) return;
        try {
            AppScanner s = new AppScanner(c);
            s.withTrackers = true;   // 2.6.0: one new app: its tracker list is ready when the user opens it
            PackageInfo p = s.installed(pkg);
            if (p == null) return;
            Verdict v = s.scanInstalled(p);
            ScanCache.get(c).flush();
            History.add(c, History.AUTO, "Aplicație nouă verificată: " + v.target + " · " + v.levelText(),
                v.isThreat() ? ScanEngine.firstReason(v) : null, v.isThreat() ? ScanEngine.sourcesOf(v) : null);
            FindingsStore.updateApp(c, v);
            if (v.autoIsolate() && AutoQuarantine.enabled(c)) {
                AutoQuarantine.appFound(c, v, pkg);   // 2.6.0: confirmed malware → ask to uninstall right away
            } else if (v.isThreat()) {
                Notifier.threat(c, pkg.hashCode(), (v.level == Verdict.Level.MALWARE ? "Malware instalat: " : "Aplicație suspectă instalată: ") + v.target,
                    v.reasons.isEmpty() ? "Deschide Kira pentru detalii." : v.reasons.get(0), "apps", v.stalkerware);
            } else {
                Notifier.info(c, pkg.hashCode(), "Kira a verificat " + v.target,
                    v.level == Verdict.Level.INFO ? "Nicio amenințare. Are câteva lucruri de urmărit (detalii în Kira)." : "Nicio problemă găsită.", "apps");
            }
            ScanEngine.changed();
        } catch (Throwable ignored) {}
    }

    private void stopWatcher() {
        stopAccess();
        if (watcher != null) { watcher.stop(); watcher = null; }
        if (pkgReceiver != null) { try { unregisterReceiver(pkgReceiver); } catch (Throwable ignored) {} pkgReceiver = null; }
    }

    private void stopNow() {
        stopWatcher();
        try { stopForeground(STOP_FOREGROUND_REMOVE); } catch (Throwable ignored) {}
        stopSelf();
    }

    private Notification build() {
        StringBuilder text = new StringBuilder();
        ScanEngine.Job a = ScanEngine.APPS, f = ScanEngine.FILES, u = ScanEngine.USB;
        if (a.running) text.append("Aplicații: ").append(a.total > 0 ? a.done + " / " + a.total : "pregătesc…");
        if (f.running) { if (text.length() > 0) text.append(" · "); text.append("Fișiere: ").append(f.done).append(" verificate"); }
        if (u.running) { if (text.length() > 0) text.append(" · "); text.append("Stick/card: ").append(u.done).append(" verificate"); }
        boolean scanning = text.length() > 0;
        if (!scanning) text.append(watchWanted(this) ? "Verifică automat fișierele noi și aplicațiile instalate." : "Verifică automat fiecare aplicație instalată.");
        Intent open = new Intent(this, MainActivity.class).putExtra(MainActivity.EXTRA_TAB, (f.running || u.running) && !a.running ? "files" : "apps")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent pi = PendingIntent.getActivity(this, 1, open, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification.Builder b = new Notification.Builder(this, Notifier.CH_STATUS)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle(scanning ? "Kira scanează…" : "Kira te protejează")
            .setContentText(text)
            .setContentIntent(pi)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setCategory(Notification.CATEGORY_PROGRESS);
        if (a.running) b.setProgress(Math.max(1, a.total), a.done, a.total == 0);
        else if (f.running || u.running) b.setProgress(0, 0, true);
        if (scanning) {
            PendingIntent stop = PendingIntent.getService(this, 2, new Intent(this, GuardService.class).setAction(ACTION_STOP_SCANS),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
            b.addAction(new Notification.Action.Builder(null, "Oprește scanarea", stop).build());
        }
        return b.build();
    }

    @Override public void onDestroy() {
        stopWatcher();
        instance = null;
        super.onDestroy();
    }

    @Override public void onTrimMemory(int level) {
        super.onTrimMemory(level);
        if (watcher != null) watcher.trim();
    }

    @Override public IBinder onBind(Intent intent) { return null; }
}
