package com.kira.mobile;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.provider.Settings;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Counts which personal data each installed app has actually been GRANTED. Purely local, read-only. */
final class PrivacyAudit {
    static final class AppData {
        String label, pkg;
        int weight;
        final List<String> data = new ArrayList<String>();
    }

    static final class Result {
        int score = 100;
        final List<AppData> heavy = new ArrayList<AppData>();   // apps with too much access
        final List<AppData> all = new ArrayList<AppData>();
    }

    private static final Map<String, Object[]> GROUPS = new LinkedHashMap<String, Object[]>();
    static {
        g("Locație în fundal", 5, "android.permission.ACCESS_BACKGROUND_LOCATION");
        g("Locație", 3, "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION");
        g("Microfon", 4, "android.permission.RECORD_AUDIO");
        g("Cameră", 3, "android.permission.CAMERA");
        g("Contacte", 3, "android.permission.READ_CONTACTS");
        g("SMS", 5, "android.permission.READ_SMS", "android.permission.RECEIVE_SMS");
        g("Jurnal apeluri", 4, "android.permission.READ_CALL_LOG");
        g("Număr de telefon / stare apel", 1, "android.permission.READ_PHONE_STATE", "android.permission.READ_PHONE_NUMBERS");
        g("Calendar", 2, "android.permission.READ_CALENDAR");
        g("Date de sănătate / senzori", 2, "android.permission.BODY_SENSORS", "android.permission.ACTIVITY_RECOGNITION");
        g("Poze și video", 2, "android.permission.READ_MEDIA_IMAGES", "android.permission.READ_MEDIA_VIDEO", "android.permission.READ_EXTERNAL_STORAGE");
        g("Dispozitive din apropiere", 1, "android.permission.BLUETOOTH_SCAN", "android.permission.NEARBY_WIFI_DEVICES");
    }
    private static void g(String name, int w, String... perms) { GROUPS.put(name, new Object[]{w, perms}); }

    static Result run(Context c) {
        Result r = new Result();
        PackageManager pm = c.getPackageManager();
        String a11y = Settings.Secure.getString(c.getContentResolver(), "enabled_accessibility_services");
        String notif = Settings.Secure.getString(c.getContentResolver(), "enabled_notification_listeners");
        List<PackageInfo> pkgs;
        try { pkgs = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS); } catch (Exception e) { return r; }
        int penalty = 0;
        for (PackageInfo p : pkgs) {
            ApplicationInfo ai = p.applicationInfo;
            if (ai == null || (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0 || p.packageName.equals(c.getPackageName())) continue;
            AppData d = new AppData();
            d.pkg = p.packageName;
            try { d.label = String.valueOf(ai.loadLabel(pm)); } catch (Exception e) { d.label = p.packageName; }
            if (p.requestedPermissions != null && p.requestedPermissionsFlags != null) {
                for (Map.Entry<String, Object[]> e : GROUPS.entrySet()) {
                    String[] perms = (String[]) e.getValue()[1];
                    boolean granted = false;
                    for (int i = 0; i < p.requestedPermissions.length && !granted; i++)
                        if ((p.requestedPermissionsFlags[i] & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0)
                            for (String x : perms) if (x.equals(p.requestedPermissions[i])) { granted = true; break; }
                    if (granted) {
                        if (e.getKey().equals("Locație") && d.data.contains("Locație în fundal")) continue;
                        d.data.add(e.getKey()); d.weight += (Integer) e.getValue()[0];
                    }
                }
            }
            if (a11y != null && a11y.contains(p.packageName + "/")) { d.data.add("Accesibilitate (vede tot ecranul)"); d.weight += 5; }
            if (notif != null && notif.contains(p.packageName + "/")) { d.data.add("Citește notificările"); d.weight += 4; }
            if (d.data.isEmpty()) continue;
            r.all.add(d);
            if (d.weight >= 10 || d.data.size() >= 4) { r.heavy.add(d); penalty += 6; }
            else if (d.weight >= 6) penalty += 2;
        }
        Comparator<AppData> byWeight = new Comparator<AppData>() {
            @Override public int compare(AppData a, AppData b) { return b.weight - a.weight; }
        };
        Collections.sort(r.heavy, byWeight);
        Collections.sort(r.all, byWeight);
        r.score = Math.max(0, 100 - Math.min(70, penalty));
        return r;
    }
}
