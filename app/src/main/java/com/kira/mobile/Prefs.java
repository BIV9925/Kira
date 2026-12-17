package com.kira.mobile;

import android.content.Context;
import android.content.SharedPreferences;

/** All settings live in app-private storage. Defaults keep the app fully offline. */
public final class Prefs {
    private Prefs() {}
    public static SharedPreferences of(Context c) {
        return c.getApplicationContext().getSharedPreferences("kira_prefs", Context.MODE_PRIVATE);
    }
    /** Optional Google Safe Browsing hash-prefix check. Off by default. */
    public static boolean onlineLinkCheck(Context c) { return !offline(c) && of(c).getBoolean("online_sb", false) && !safeBrowsingKey(c).isEmpty(); }
    /** 2.4.0 master switch: no connection at all (updates, Safe Browsing, VirusTotal, short links). */
    public static boolean offline(Context c) { return of(c).getBoolean("offline_mode", false); }
    public static String safeBrowsingKey(Context c) { return of(c).getString("sb_key", "").trim(); }
    public static String bazaarKey(Context c) { return of(c).getString("mb_key", "").trim(); }
    public static boolean autoUpdate(Context c) { return !offline(c) && of(c).getBoolean("auto_update", false); }
    /** Automatic check of new files (needs all-files access). */
    public static boolean watchFiles(Context c) { return of(c).getBoolean("watch_files", false); }
    /** Check every app right after installation (small permanent notification). On by default. */
    public static boolean installGuard(Context c) { return of(c).getBoolean("install_guard", true); }
    /** Optional hash lookup on VirusTotal with the user's own key. */
    public static String virusTotalKey(Context c) { return of(c).getString("vt_key", "").trim(); }
    /** Full scan every 24 hours. On by default. */
    public static boolean dailyScan(Context c) { return of(c).getBoolean("daily_scan", true); }
    public static boolean filterAdult(Context c) { return of(c).getBoolean("filter_adult", false); }
    public static boolean filterGambling(Context c) { return of(c).getBoolean("filter_gambling", false); }
    /** 2.6.0 Kira Pro: complete reports (all permissions, trackers, network, AI score, hashes, export). Free, off by default. */
    public static boolean pro(Context c) { return of(c).getBoolean("pro_mode", false); }
    /** 2.6.0 Pro: the web filter also notes which app looked up which domain (kept only on the phone). Needs explicit consent. */
    public static boolean dnsPerApp(Context c) { return of(c).getBoolean("dns_per_app", false); }
}
