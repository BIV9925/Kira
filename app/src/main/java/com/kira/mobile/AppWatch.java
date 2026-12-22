package com.kira.mobile;

import android.app.NotificationManager;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.database.ContentObserver;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;

import java.io.File;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * 2.8.0: remembers small facts about apps, only on this phone:
 *  - which APK file an app came from (WhatsApp, Telegram, Download…);
 *  - what the previous version of an app could do ({@link AppHistory});
 *  - which apps have Accessibility / notification access, so that a NEW one is noticed at once.
 * The last check runs immediately while Kira's background protection is on, otherwise at the 15-minute job.
 */
final class AppWatch {
    private AppWatch() {}

    static final String A11Y = "enabled_accessibility_services", NOTIF = "enabled_notification_listeners";
    private static final long WEEK = 7L * 24 * 3600 * 1000;

    static boolean enabled(Context c) { return Prefs.of(c).getBoolean("access_guard", true); }

    private static SharedPreferences store(Context c, String name) { return c.getSharedPreferences(name, Context.MODE_PRIVATE); }

    // ------------------------------------------------------------------ where an APK came from

    /** An APK file arrived (called by FileWatcher after the check). */
    static void apkArrived(Context c, File apk) {
        try {
            PackageInfo p = c.getPackageManager().getPackageArchiveInfo(apk.getPath(), 0);
            if (p == null) return;
            SharedPreferences s = store(c, "kira_origin");
            SharedPreferences.Editor e = s.edit();
            long now = System.currentTimeMillis();
            for (Map.Entry<String, ?> x : s.getAll().entrySet()) if (now - time(String.valueOf(x.getValue())) > 4 * WEEK && !installed(c, x.getKey())) e.remove(x.getKey());
            e.putString(p.packageName, now + "|" + apk.getPath()).apply();
        } catch (Throwable ignored) {}
    }

    private static long time(String v) { try { return Long.parseLong(v.substring(0, v.indexOf('|'))); } catch (Exception e) { return 0; } }
    private static boolean installed(Context c, String pkg) { try { c.getPackageManager().getPackageInfo(pkg, 0); return true; } catch (Exception e) { return false; } }

    /** Path of the APK file an app was installed from, when Kira saw it arrive in the week before. */
    static String origin(Context c, PackageInfo p) {
        String v = store(c, "kira_origin").getString(p.packageName, null);
        if (v == null) return null;
        long t = time(v), inst = p.lastUpdateTime;
        return t <= inst + 60_000 && inst - t < WEEK ? v.substring(v.indexOf('|') + 1) : null;
    }

    // ------------------------------------------------------------------ previous version

    /** Saves what this version can do and returns the previous version, or null when this is the first one seen. */
    static synchronized AppHistory.Snapshot remember(Context c, String pkg, AppHistory.Snapshot now) {
        SharedPreferences s = store(c, "kira_versions");
        String[] v = s.getString(pkg, "").split("\n", -1);
        AppHistory.Snapshot cur = AppHistory.Snapshot.decode(v[0]), prev = v.length > 1 ? AppHistory.Snapshot.decode(v[1]) : null;
        // the same installed version scanned again: keep comparing it with the one before
        if (cur != null && cur.time != now.time) prev = cur;
        String text = now.encode() + (prev == null ? "" : "\n" + prev.encode());
        if (!text.equals(s.getString(pkg, ""))) s.edit().putString(pkg, text).apply();
        return prev;
    }

    // ------------------------------------------------------------------ special access

    /** Packages that have Accessibility / notification access now; null when Android does not say. */
    static Set<String> holders(Context c, String setting) {
        Set<String> out = new HashSet<String>();
        try {
            String v = Settings.Secure.getString(c.getContentResolver(), setting);
            if (v != null) for (String x : v.split(":")) { int i = x.indexOf('/'); if (i > 0) out.add(x.substring(0, i)); }
            return out;
        } catch (Throwable e) { return null; }
    }

    /** Minutes between the installation and the moment Kira noticed the access; -1 when it was there before Kira looked. */
    static int minutesAfterInstall(Context c, String setting, PackageInfo p) {
        long t = store(c, "kira_access").getLong(setting + ":" + p.packageName, 0);
        return t <= 0 || t < p.firstInstallTime ? -1 : (int) Math.min(Integer.MAX_VALUE, (t - p.firstInstallTime) / 60000);
    }

    /** Compares the access lists with the last ones seen and warns about new apps from outside the stores. */
    static synchronized void checkAccess(Context c) {
        SharedPreferences s = store(c, "kira_access");
        for (String setting : new String[]{A11Y, NOTIF}) {
            Set<String> now = holders(c, setting);
            if (now == null) continue;
            boolean first = !s.contains("seen_" + setting);
            Set<String> before = s.getStringSet("seen_" + setting, new HashSet<String>());
            if (!first && before.equals(now)) continue;
            SharedPreferences.Editor e = s.edit().putStringSet("seen_" + setting, new HashSet<String>(now));
            for (String p : before) if (!now.contains(p)) e.remove(setting + ":" + p);
            Set<String> fresh = new HashSet<String>(now);
            fresh.removeAll(before);
            if (!first) for (String p : fresh) e.putLong(setting + ":" + p, System.currentTimeMillis());
            e.commit();
            // the first look only learns what is already there: the normal app scan judges those apps
            if (!first && enabled(c)) for (String p : fresh) try { alert(c, p, setting); } catch (Throwable ignored) {}
        }
    }

    private static void alert(Context c, String pkg, String setting) {
        if (pkg.equals(c.getPackageName())) return;
        AppScanner scan = new AppScanner(c);
        PackageInfo p = scan.installed(pkg);
        if (p == null || !scan.outsideStores(p)) return;
        Verdict v = scan.scanInstalled(p);
        ScanCache.get(c).flush();
        if (v.level == Verdict.Level.CLEAN && v.trusted) return;        // the user marked it as trusted
        boolean a11y = A11Y.equals(setting);
        String what = a11y ? "Accesibilitate (poate vedea ecranul și apăsa în locul tău)" : "acces la notificări (poate citi codurile primite de la bancă)";
        String title = (v.isThreat() ? "Pericol: " : "Verifică: ") + v.target + " a primit " + (a11y ? "Accesibilitate" : "acces la notificări");
        String text = "Aplicația nu este din magazinul oficial și tocmai a primit " + what + ". "
            + (v.isThreat() ? ScanEngine.firstReason(v) + " " : "") + "Dacă nu ai permis tu asta, atinge aici și oprește-i accesul.";
        History.add(c, v.isThreat() ? History.DETECTION : History.AUTO, title, text, null);
        if (v.isThreat()) FindingsStore.addApp(c, v);
        Intent open = new Intent(a11y ? Settings.ACTION_ACCESSIBILITY_SETTINGS : "android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        Notifier.access(c, (setting + pkg).hashCode(), title, text, open, v.isThreat(), v.stalkerware);
        ScanEngine.changed();
    }

    /** Listens for changes while the background protection runs. */
    static ContentObserver listen(final Context c) {
        ContentObserver o = new ContentObserver(new Handler(Looper.getMainLooper())) {
            @Override public void onChange(boolean self) {
                Workers.WATCH.execute(new Runnable() { @Override public void run() { try { checkAccess(c); } catch (Throwable ignored) {} } });
            }
        };
        try {
            for (String s : new String[]{A11Y, NOTIF}) c.getContentResolver().registerContentObserver(Settings.Secure.getUriFor(s), false, o);
            o.onChange(false);      // what changed while Kira was not listening
            return o;
        } catch (Throwable e) { return null; }
    }

    // ------------------------------------------------------------------ installation chain

    /** Apps that legitimately install other apps: update managers and APK installers people choose themselves. */
    private static final Set<String> INSTALLERS = new HashSet<String>(Arrays.asList(
        "dev.imranr.obtainium", "dev.imranr.obtainium.fdroid", "com.apkmirror.helper.prod", "com.apkpure.aegon", "com.uptodown", "com.aefyr.sai", "com.aefyr.sai.fdroid",
        "com.rosan.installer.x", "com.rosan.installer.x.revived", "io.github.muntashirakon.AppManager", "com.topjohnwu.magisk", "me.zhanghai.android.files", "moe.shizuku.privileged.api", "com.kira.mobile"));

    static InstallChain.Facts facts(Context c, PackageInfo p, PermissionAudit.Input in, String installer, boolean hidden, boolean packed, boolean impostor) {
        InstallChain.Facts f = new InstallChain.Facts();
        f.sideloaded = true;
        f.filePath = origin(c, p);
        f.hidden = hidden; f.packed = packed; f.impostor = impostor;
        f.a11yOn = in.a11yOn; f.notifOn = in.notifOn; f.adminOn = in.adminOn;
        f.smsGranted = !in.defaultSms && (in.granted.contains("android.permission.READ_SMS") || in.granted.contains("android.permission.RECEIVE_SMS"));
        f.overlayGranted = in.granted.contains("android.permission.SYSTEM_ALERT_WINDOW");
        f.installGranted = in.granted.contains("android.permission.REQUEST_INSTALL_PACKAGES");
        if (f.a11yOn) f.a11yAfterMin = minutesAfterInstall(c, A11Y, p);
        if (f.notifOn) f.notifAfterMin = minutesAfterInstall(c, NOTIF, p);
        if (installer != null && !INSTALLERS.contains(installer) && !installer.equals(p.packageName) && !installer.equals("com.android.shell")) {
            try {
                PackageManager pm = c.getPackageManager();
                ApplicationInfo a = pm.getApplicationInfo(installer, 0);
                if ((a.flags & ApplicationInfo.FLAG_SYSTEM) == 0) f.droppedBy = String.valueOf(a.loadLabel(pm));
            } catch (Exception ignored) { /* the installer is gone or it is only a label written by a tool: nothing to say */ }
        }
        return f;
    }
}
