package com.kira.mobile;

import android.app.AppOpsManager;
import android.app.usage.NetworkStats;
import android.app.usage.NetworkStatsManager;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Uri;
import android.os.Build;
import android.os.Process;
import android.provider.Settings;

import java.util.Calendar;
import java.util.HashMap;
import java.util.Map;

/**
 * 2.6.0 Kira Pro: how much data each app sent and received, from Android's own counters (NetworkStatsManager).
 * Needs "Acces la datele de utilizare" (Usage access), which the user grants in Settings; Kira reads only numbers,
 * locally. Works together with any VPN (NordVPN included): Android counts the traffic per app before it enters the VPN.
 */
final class NetworkUsage {
    static final class Stats {
        long wifiRx, wifiTx, mobileRx, mobileTx, bgRx, bgTx, nightRx, nightTx;
        long rx() { return wifiRx + mobileRx; }
        long tx() { return wifiTx + mobileTx; }
        long total() { return rx() + tx(); }
    }

    private NetworkUsage() {}

    @SuppressWarnings("deprecation")
    static boolean hasAccess(Context c) {
        try {
            AppOpsManager ops = c.getSystemService(AppOpsManager.class);
            int mode = Build.VERSION.SDK_INT >= 29
                ? ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), c.getPackageName())
                : ops.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), c.getPackageName());
            return mode == AppOpsManager.MODE_ALLOWED;
        } catch (Exception e) { return false; }
    }

    static Intent settingsIntent(Context c) {
        Intent i = new Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS);
        if (Build.VERSION.SDK_INT >= 29) i.setData(Uri.parse("package:" + c.getPackageName()));
        return i;
    }

    /** Totals per app (uid) for the last {@code days} days. Empty map without access. */
    static Map<Integer, Stats> perApp(Context c, int days) {
        Map<Integer, Stats> out = new HashMap<Integer, Stats>();
        if (!hasAccess(c)) return out;
        NetworkStatsManager nsm = c.getSystemService(NetworkStatsManager.class);
        if (nsm == null) return out;
        long end = System.currentTimeMillis(), start = end - days * 24L * 3600 * 1000;
        add(nsm, ConnectivityManager.TYPE_WIFI, start, end, out, 0);
        add(nsm, ConnectivityManager.TYPE_MOBILE, start, end, out, 0);
        // night = 00:00-06:00 of each day (Android keeps the counters in blocks of about 2 hours, so this is approximate)
        Calendar cal = Calendar.getInstance();
        cal.set(Calendar.HOUR_OF_DAY, 0); cal.set(Calendar.MINUTE, 0); cal.set(Calendar.SECOND, 0); cal.set(Calendar.MILLISECOND, 0);
        for (int d = 0; d < days; d++) {
            long ns = cal.getTimeInMillis(), ne = ns + 6L * 3600 * 1000;
            if (ns < end) {
                add(nsm, ConnectivityManager.TYPE_WIFI, ns, Math.min(ne, end), out, 1);
                add(nsm, ConnectivityManager.TYPE_MOBILE, ns, Math.min(ne, end), out, 1);
            }
            cal.add(Calendar.DAY_OF_MONTH, -1);
        }
        return out;
    }

    static Stats forUid(Context c, int uid, int days) {
        Stats s = perApp(c, days).get(uid);
        return s == null ? new Stats() : s;
    }

    /** part 0 = whole period (Wi-Fi / mobile / background), part 1 = night window only. */
    @SuppressWarnings("deprecation")
    private static void add(NetworkStatsManager nsm, int type, long start, long end, Map<Integer, Stats> out, int part) {
        NetworkStats ns = null;
        try {
            ns = nsm.querySummary(type, null, start, end);
            NetworkStats.Bucket b = new NetworkStats.Bucket();
            while (ns.hasNextBucket()) {
                ns.getNextBucket(b);
                int uid = b.getUid();
                Stats s = out.get(uid);
                if (s == null) { s = new Stats(); out.put(uid, s); }
                if (part == 1) { s.nightRx += b.getRxBytes(); s.nightTx += b.getTxBytes(); continue; }
                if (type == ConnectivityManager.TYPE_WIFI) { s.wifiRx += b.getRxBytes(); s.wifiTx += b.getTxBytes(); }
                else { s.mobileRx += b.getRxBytes(); s.mobileTx += b.getTxBytes(); }
                if (b.getState() == NetworkStats.Bucket.STATE_DEFAULT) { s.bgRx += b.getRxBytes(); s.bgTx += b.getTxBytes(); }
            }
        } catch (Exception ignored) {
        } finally { if (ns != null) ns.close(); }
    }

    static String size(long bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return Math.round(bytes / 1024.0) + " KB";
        if (bytes < 1024L * 1024 * 1024) return String.format(java.util.Locale.ROOT, "%.1f MB", bytes / 1048576.0);
        return String.format(java.util.Locale.ROOT, "%.2f GB", bytes / 1073741824.0);
    }

    /** Plain lines for the Pro report. */
    static String text(Stats s, int days) {
        if (s.total() == 0) return "Nicio activitate de rețea în ultimele " + days + " zile.";
        StringBuilder b = new StringBuilder();
        b.append("Ultimele ").append(days).append(" zile: a trimis ").append(size(s.tx())).append(", a primit ").append(size(s.rx())).append(".\n");
        b.append("Wi-Fi: ↑ ").append(size(s.wifiTx)).append(" ↓ ").append(size(s.wifiRx))
            .append(" · Date mobile: ↑ ").append(size(s.mobileTx)).append(" ↓ ").append(size(s.mobileRx)).append('\n');
        b.append("În fundal (când nu o foloseai): ↑ ").append(size(s.bgTx)).append(" ↓ ").append(size(s.bgRx)).append('\n');
        b.append("Noaptea (00-06, aproximativ): ↑ ").append(size(s.nightTx)).append(" ↓ ").append(size(s.nightRx));
        if (s.tx() > 0 && s.bgTx > s.tx() * 0.6 && s.tx() > 5L * 1024 * 1024)
            b.append("\n⚠ Trimite mai multe date în fundal decât când o folosești. Normal pentru backup, sincronizare sau mesagerie; ciudat pentru o aplicație simplă.");
        return b.toString();
    }
}
