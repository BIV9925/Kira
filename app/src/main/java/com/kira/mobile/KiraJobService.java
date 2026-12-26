package com.kira.mobile;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.ChangedPackages;
import android.content.pm.PackageInfo;

import java.util.ArrayList;
import java.util.List;

/**
 * Background protection without a permanent service:
 *  - job 1 (every 15 min, the shortest Android allows; no network): apps installed or updated since the last check
 *  - job 2 (daily, Wi-Fi only, opt-in): refreshes the signature database
 *  - job 3 (every 24h, battery not low, on by default): full app scan + files changed in the watched folders
 */
public final class KiraJobService extends JobService {
    static final int JOB_SCAN = 1, JOB_UPDATE = 2, JOB_DAILY = 3;
    /** One flag per job: Android stopping one of them must not stop (or restart) the others. */
    private static final java.util.concurrent.atomic.AtomicBoolean[] STOP = {new java.util.concurrent.atomic.AtomicBoolean(), new java.util.concurrent.atomic.AtomicBoolean(),
        new java.util.concurrent.atomic.AtomicBoolean(), new java.util.concurrent.atomic.AtomicBoolean()};
    private static java.util.concurrent.atomic.AtomicBoolean stop(int job) { return STOP[job > 0 && job < STOP.length ? job : 0]; }
    private static boolean stopRequested() { return stop(JOB_DAILY).get(); }

    public static void schedule(Context c) {
        JobScheduler js = c.getSystemService(JobScheduler.class);
        if (js == null) return;
        ComponentName cn = new ComponentName(c, KiraJobService.class);
        js.schedule(new JobInfo.Builder(JOB_SCAN, cn).setPeriodic(15L * 60 * 1000).setPersisted(true).build());
        if (Prefs.autoUpdate(c)) {
            if (js.getPendingJob(JOB_UPDATE) == null) js.schedule(new JobInfo.Builder(JOB_UPDATE, cn).setPeriodic(24L * 3600 * 1000)
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_UNMETERED).setRequiresBatteryNotLow(true)
                .setPersisted(true).build());
        } else js.cancel(JOB_UPDATE);
        if (Prefs.dailyScan(c)) {
            if (js.getPendingJob(JOB_DAILY) == null)
                js.schedule(new JobInfo.Builder(JOB_DAILY, cn).setPeriodic(24L * 3600 * 1000)
                    .setRequiresBatteryNotLow(true).setPersisted(true).build());
        } else js.cancel(JOB_DAILY);
    }

    @Override public boolean onStartJob(final JobParameters params) {
        new Thread(new Runnable() {
            @Override public void run() {
                stop(params.getJobId()).set(false);
                try { android.os.Process.setThreadPriority(android.os.Process.THREAD_PRIORITY_BACKGROUND); } catch (Throwable ignored) {}
                try {
                    WebFilterVpn.resume(KiraJobService.this);
                    if (params.getJobId() == JOB_DAILY) { dailyScan(KiraJobService.this); return; }
                    if (params.getJobId() == JOB_UPDATE) {
                        new SignatureUpdater(KiraJobService.this).updateAll(new SignatureUpdater.Progress() {
                            @Override public void step(String t) {}
                        });
                    }
                    scanChangedApps(KiraJobService.this, true);
                    FindingsStore.prune(KiraJobService.this);
                    PhoneCheck.refresh(KiraJobService.this, true);
                    AppWatch.checkAccess(KiraJobService.this);   // 2.8.0: new Accessibility / notification access
                } catch (Exception ignored) {
                } finally { jobFinished(params, false); }
            }
        }, "kira-job").start();
        return true;
    }

    @Override public boolean onStopJob(JobParameters params) { stop(params.getJobId()).set(true); return true; }

    /** The 24-hour scan: every app, then the files that changed in the watched folders since the last run. */
    static void dailyScan(Context c) {
        SharedPreferences p = Prefs.of(c);
        if (!ScanEngine.APPS.running) {
            AppScanner s = new AppScanner(c);
            List<PackageInfo> apps = s.installedApps(p.getBoolean("scan_system", false));
            List<Verdict> found = new ArrayList<Verdict>();
            int threats = 0, n = 0;
            for (PackageInfo info : apps) {
                if (stopRequested()) return;          // Android asked us to stop: the job runs again later
                n++;
                try {
                    Verdict v = s.scanInstalled(info);
                    if (v.level != Verdict.Level.CLEAN) { found.add(v); if (v.isThreat()) threats++; }
                } catch (Throwable ignored) {}
            }
            ScanCache.get(c).flush();
            FindingsStore.save(c, "app", found);
            FindingsStore.prune(c);               // uninstalled while the scan was running
            History.add(c, History.SCAN, "Scanare zilnică: aplicații", ScanEngine.summaryText(n, found, "aplicații"), null);
            p.edit().putInt("last_threats", threats).putInt("last_scan_count", n).putLong("last_scan", System.currentTimeMillis()).apply();
            if (threats > 0) Notifier.threat(c, 9105, "Scanarea zilnică: " + threats + (threats == 1 ? " amenințare" : " amenințări"),
                "Deschide Kira › Aplicații pentru detalii.", "apps");
        }
        // 2.7.0: system / firmware check (system apps are hashed once, then only after an update)
        if (!stopRequested()) try {
            int before = 0;
            for (Verdict x : FindingsStore.load(c, "system")) if (x.level == Verdict.Level.MALWARE) before++;
            SystemCheck.Result r = SystemCheck.run(c, new SystemCheck.Progress() {
                @Override public void update(String text) {}
                @Override public boolean cancelled() { return stopRequested(); }
            });
            int after = 0;
            for (Verdict x : FindingsStore.load(c, "system")) if (x.level == Verdict.Level.MALWARE) after++;
            if (after > before) Notifier.threat(c, 9104, "Problemă în sistemul telefonului",
                r.device.reasons.isEmpty() ? "Deschide Kira › Aplicații › Verifică sistemul." : r.device.reasons.get(0), "apps");
        } catch (Throwable ignored) {}
        if (FileWatcher.canRead(c) && !ScanEngine.FILES.running) {
            long since = p.getLong("daily_files_since", System.currentTimeMillis() - 7L * 24 * 3600 * 1000);
            long started = System.currentTimeMillis();
            FileScanner fs = new FileScanner(c);
            int bad = 0;
            for (java.io.File f : FileWatcher.changedSince(since, 3000)) {
                if (stopRequested()) return;
                Verdict v = fs.scanDocument(android.net.Uri.fromFile(f), f.getName(), f.length());
                if (v == null || v.level == Verdict.Level.CLEAN || v.level == Verdict.Level.ERROR) continue;
                v.kind = "file"; v.uri = android.net.Uri.fromFile(f).toString(); v.detail = f.getParent() + "  ·  " + v.detail;
                boolean gone = AutoQuarantine.fileFound(c, v, android.net.Uri.fromFile(f), true) == AutoQuarantine.ISOLATED;
                if (!gone) FindingsStore.addFile(c, v);
                if (v.isThreat()) { if (!gone) bad++; History.add(c, History.DETECTION, v.levelText() + ": " + v.target, ScanEngine.firstReason(v), ScanEngine.sourcesOf(v)); }
            }
            p.edit().putLong("daily_files_since", started).apply();
            if (bad > 0) Notifier.threat(c, 9106, "Scanarea zilnică: " + bad + " fișiere periculoase", "Deschide Kira › Fișiere pentru carantină.", "files");
        }
        p.edit().putLong("daily_scan_at", System.currentTimeMillis()).apply();
    }

    /** Scans apps installed/updated since the previous call. Returns the verdicts of threats. */
    static List<Verdict> scanChangedApps(Context c, boolean notify) {
        FindingsStore.recheckApps(c);
        List<Verdict> threats = new ArrayList<Verdict>();
        SharedPreferences p = Prefs.of(c);
        // Android counts the changes from 0 again after every restart: an old number would hide all the apps installed since then
        int boot = android.provider.Settings.Global.getInt(c.getContentResolver(), android.provider.Settings.Global.BOOT_COUNT, 0);
        boolean first = !p.contains("pkg_seq");
        int seq = p.getInt("pkg_boot", boot) == boot ? p.getInt("pkg_seq", 0) : 0;
        ChangedPackages changed = c.getPackageManager().getChangedPackages(seq);
        if (changed == null) { p.edit().putInt("pkg_seq", seq).putInt("pkg_boot", boot).apply(); return threats; }
        AppScanner scanner = new AppScanner(c);
        for (String pkg : changed.getPackageNames()) {
            if (pkg.equals(c.getPackageName())) continue;
            PackageInfo info = scanner.installed(pkg);
            if (info == null) { FindingsStore.appGone(c, pkg); continue; } // uninstalled
            Verdict v = scanner.scanInstalled(info);
            if (!first) History.add(c, History.AUTO, "Aplicație nouă verificată: " + v.target + " · " + v.levelText(),
                v.isThreat() ? ScanEngine.firstReason(v) : null, v.isThreat() ? ScanEngine.sourcesOf(v) : null);
            FindingsStore.updateApp(c, v);
            if (v.isThreat()) {
                threats.add(v);
                if (notify && v.autoIsolate() && AutoQuarantine.enabled(c)) AutoQuarantine.appFound(c, v, pkg);
                else if (notify) Notifier.threat(c, pkg.hashCode(),
                    (v.level == Verdict.Level.MALWARE ? "Malware detectat: " : "Aplicație suspectă: ") + v.target,
                    v.reasons.isEmpty() ? "Deschide Kira pentru detalii." : v.reasons.get(0), "apps", v.stalkerware);
            }
        }
        ScanCache.get(c).flush();
        p.edit().putInt("pkg_seq", changed.getSequenceNumber()).putInt("pkg_boot", boot).apply();
        return threats;
    }
}
