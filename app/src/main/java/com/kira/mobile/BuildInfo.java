package com.kira.mobile;

import android.content.Context;
import android.content.pm.PackageInfo;

final class BuildInfo {
    private BuildInfo() {}
    static PackageInfo self(Context c) {
        try { return c.getPackageManager().getPackageInfo(c.getPackageName(), 0); }
        catch (Exception e) { return null; }
    }
    static long versionCode(Context c) { PackageInfo p = self(c); return p == null ? 0 : android.os.Build.VERSION.SDK_INT >= 28 ? p.getLongVersionCode() : p.versionCode; }
    static String versionName(Context c) { PackageInfo p = self(c); return p == null ? "?" : p.versionName; }
    static long lastUpdate(Context c) { PackageInfo p = self(c); return p == null ? 0 : p.lastUpdateTime; }
}
