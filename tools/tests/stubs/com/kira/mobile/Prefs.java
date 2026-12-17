package com.kira.mobile;

/** Test stub: everything off (no online checks in tests). */
final class Prefs {
    static boolean filterAdult(android.content.Context c) { return false; }
    static boolean filterGambling(android.content.Context c) { return false; }
    static boolean onlineLinkCheck(android.content.Context c) { return false; }
    static boolean offline(android.content.Context c) { return true; }
    static String safeBrowsingKey(android.content.Context c) { return ""; }
}
