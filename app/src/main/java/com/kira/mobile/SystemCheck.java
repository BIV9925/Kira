package com.kira.mobile;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.provider.Settings;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 2.7.0: "Verifică sistemul" – firmware / system backdoor check without root.
 *  1. preinstalled (system) apps: MD5 + SHA-256 of the APK vs known infected files, signer vs malware certificates
 *     and public AOSP test keys;
 *  2. readable system libraries and framework files (/system/lib*, /system/framework) vs known infected hashes,
 *     files that do not exist on clean phones;
 *  3. system properties set by Triada; device model in public reports;
 *  4. system apps that contacted a known backdoor server (DNS log of the web filter) or send a lot in the background;
 *  5. device health: bootloader, security patch age, root, test keys, USB debugging.
 * Results are stored as findings of kind "system" and the device score feeds the home health score.
 */
final class SystemCheck {
    interface Progress { void update(String text); boolean cancelled(); }

    static final class Result {
        Verdict device;
        final List<Verdict> apps = new ArrayList<Verdict>();
        int checkedApps, checkedLibs, unreadable;
    }

    private static final String[] SU_PATHS = {
        "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "/system/sbin/su", "/vendor/bin/su",
        "/data/local/su", "/data/local/bin/su", "/data/local/xbin/su", "/system/bin/.ext/su", "/system/usr/we-need-root/su"
    };
    private static final String[] ROOT_APPS = {
        "com.topjohnwu.magisk", "me.weishu.kernelsu", "com.rifsxd.ksunext", "me.bmax.apatch", "eu.chainfire.supersu",
        "com.koushikdutta.superuser", "com.noshufou.android.su", "com.kingroot.kinguser", "com.kingo.root", "com.zhiqupk.root.global"
    };
    /** Framework files worth hashing besides every .so in /system/lib and /system/lib64. */
    private static final String[] FRAMEWORK = {
        "/system/framework/framework.jar", "/system/framework/services.jar", "/system/framework/boot-framework.oat",
        "/system/framework/arm/boot-framework.oat", "/system/framework/arm64/boot-framework.oat",
        "/system/framework/arm/binder.so", "/system/framework/arm64/binder.so"
    };
    /** System apps for which a lot of background data is normal (store, sync, backup, updates, phone). */
    private static final String[] BUSY_OK = {
        "com.google.android.gms", "com.android.vending", "com.google.android.gsf", "com.google.android.apps.photos",
        "com.google.android.apps.docs", "com.google.android.youtube", "com.android.providers.", "com.android.phone",
        "com.android.bluetooth", "com.android.networkstack", "com.google.android.networkstack", "app.grapheneos.",
        "com.google.android.apps.maps", "com.google.android.googlequicksearchbox", "com.android.chrome",
        "com.google.android.apps.messaging", "com.google.android.gm", "com.android.updater", "com.google.android.as",
        "com.miui.cloudservice", "com.xiaomi.", "com.miui.", "com.samsung.", "com.sec.", "com.huawei.", "com.oplus.", "com.coloros."
    };

    private SystemCheck() {}

    static SystemDefense defense(Context c) { return SystemDefense.get(c); }

    static Map<String, String> getprop() {
        StringBuilder b = new StringBuilder();
        Process p = null;
        try {
            p = new ProcessBuilder("getprop").redirectErrorStream(true).start();
            try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                String line; int n = 0;
                while ((line = r.readLine()) != null && n++ < 20000) b.append(line).append('\n');
            }
        } catch (Exception ignored) {
        } finally { if (p != null) p.destroy(); }
        return SystemDefense.parseGetprop(b.toString());
    }

    /** Cheap part only (properties, files, root, patch): used for the home health score. */
    static SystemDefense.Device device(Context c, Map<String, String> props) {
        SystemDefense.Device d = new SystemDefense.Device();
        d.props = props;
        d.securityPatch = Build.VERSION.SECURITY_PATCH;
        d.buildTags = Build.TAGS;
        d.model = Build.MODEL; d.device = Build.DEVICE; d.product = Build.PRODUCT; d.brand = Build.BRAND;
        for (String s : SU_PATHS) if (new File(s).exists()) d.suFiles.add(s);
        PackageManager pm = c.getPackageManager();
        for (String pkg : ROOT_APPS) {
            try { pm.getPackageInfo(pkg, 0); d.rootApps.add(pkg); } catch (Exception ignored) {}
        }
        try { d.adbEnabled = Settings.Global.getInt(c.getContentResolver(), Settings.Global.ADB_ENABLED, 0) == 1; } catch (Exception ignored) {}
        try {
            PackageInfo android = pm.getPackageInfo("android", AppScanner.PM_FLAGS);
            for (String cert : AppScanner.certHashes(android)) if (defense(c).aospCert(cert) != null) d.platformTestKey = true;
        } catch (Exception ignored) {}
        return d;
    }

    static Result run(Context c, Progress pr) {
        SystemDefense def = defense(c);
        KiraDatabase db = KiraDatabase.get(c);
        Result res = new Result();
        Map<String, String> props = getprop();
        SystemDefense.Device dev = device(c, props);

        Verdict v = new Verdict();
        v.kind = "system";
        v.target = "Telefonul tău (firmware și sistem)";
        v.detail = "";
        String model = (Build.MANUFACTURER + " " + Build.MODEL).trim();

        // ---- 1. Triada properties, files that do not exist on clean phones, infected libraries
        if (pr != null) pr.update("Verific proprietățile sistemului…");
        for (String hit : def.propHits(props)) {
            v.add(Verdict.Level.MALWARE, 100, "Proprietate de sistem pusă de un backdoor de firmware: " + hit);
            v.confirmed = true; v.src("Indicatori publici (Kaspersky)");
        }
        for (SystemDefense.Ioc f : def.files) {
            File x = new File(f.value);
            if (!x.exists()) continue;
            String[] h = hashes(x);
            SystemDefense.Ioc known = h == null ? null : def.hash(h[0]) != null ? def.hash(h[0]) : def.hash(h[1]);
            if (known != null) { v.add(Verdict.Level.MALWARE, 100, "Fișier de sistem infectat: " + f.value + " – " + known.text()); v.confirmed = true; }
            else v.add(Verdict.Level.SUSPICIOUS, 50, "Există fișierul " + f.value + ", care nu apare pe telefoanele curate (" + f.text() + ").");
            v.src("Indicatori publici (Kaspersky)");
        }
        if (pr != null) pr.update("Verific bibliotecile de sistem…");
        List<File> libs = new ArrayList<File>();
        for (String dir : new String[]{"/system/lib64", "/system/lib"}) {
            File[] l = new File(dir).listFiles();
            if (l != null) for (File f : l) if (f.isFile() && f.getName().endsWith(".so")) libs.add(f);
        }
        for (String f : FRAMEWORK) { File x = new File(f); if (x.isFile()) libs.add(x); }
        int i = 0;
        for (File f : libs) {
            if (pr != null && pr.cancelled()) break;
            if (pr != null && (i++ % 40) == 0) pr.update("Verific bibliotecile de sistem… " + i + "/" + libs.size());
            String[] h = hashes(f);
            if (h == null) { res.unreadable++; continue; }
            res.checkedLibs++;
            SystemDefense.Ioc k = def.hash(h[0]) != null ? def.hash(h[0]) : def.hash(h[1]);
            String dbHit = db == null ? null : db.findHash(h[1]);
            if (k != null) {
                v.add(Verdict.Level.MALWARE, 100, "Bibliotecă de sistem infectată: " + f.getPath() + " – " + k.text());
                v.confirmed = true; v.src(k.source);
            } else if (dbHit != null) {
                v.add(Verdict.Level.MALWARE, 100, "Fișier de sistem identic cu un malware cunoscut: " + f.getPath() + " – " + dbHit);
                v.confirmed = true; v.src(KiraDatabase.sourceName(db.hashSource(h[1])));
            }
        }
        SystemDefense.Ioc m = def.model(Build.MODEL, Build.DEVICE, Build.PRODUCT);
        if (m != null) v.add(Verdict.Level.INFO, 25, "Modelul tău (" + model + ") apare într-un raport public: " + m.text()
            + ". Nu toate versiunile sunt afectate; verificarea aplicațiilor și bibliotecilor de mai sus spune dacă al tău este.");

        // ---- 2. preinstalled apps
        PackageManager pm = c.getPackageManager();
        List<PackageInfo> all = new ArrayList<PackageInfo>();
        try { all = pm.getInstalledPackages(AppScanner.PM_FLAGS); } catch (Exception ignored) {}
        Map<Integer, NetworkUsage.Stats> net = NetworkUsage.perApp(c, 7);
        DnsLog dns = DnsLog.get(c);
        SharedPreferences cache = c.getSharedPreferences("kira_syscheck", Context.MODE_PRIVATE);
        SharedPreferences.Editor ce = cache.edit();
        int n = 0, sys = 0;
        for (PackageInfo p : all) if (p.applicationInfo != null && (p.applicationInfo.flags & ApplicationInfo.FLAG_SYSTEM) != 0) sys++;
        for (PackageInfo p : all) {
            ApplicationInfo ai = p.applicationInfo;
            if (ai == null || (ai.flags & ApplicationInfo.FLAG_SYSTEM) == 0) continue;
            if (pr != null && pr.cancelled()) break;
            n++;
            if (pr != null && (n % 10) == 1) pr.update("Verific aplicațiile preinstalate… " + n + "/" + sys);
            res.checkedApps++;
            String label = p.packageName;
            try { label = String.valueOf(ai.loadLabel(pm)); } catch (Exception ignored) {}
            Verdict a = new Verdict();
            a.kind = "system"; a.target = label; a.detail = p.packageName + (p.versionName != null ? "  v" + p.versionName : "");
            String family = null;

            String key = p.packageName + "@" + p.lastUpdateTime, cached = cache.getString(key, null);
            String[] h = cached != null && cached.contains(",") ? cached.split(",", 2) : null;
            if (h == null && ai.sourceDir != null) {
                h = hashes(new File(ai.sourceDir));
                if (h != null) ce.putString(key, h[0] + "," + h[1]);
            }
            if (h != null) {
                a.sha256 = h[1];
                SystemDefense.Ioc k = def.hash(h[0]) != null ? def.hash(h[0]) : def.hash(h[1]);
                if (k != null) { a.add(Verdict.Level.MALWARE, 100, "Aplicația preinstalată este identică cu una infectată: " + k.text()); a.confirmed = true; a.src(k.source); family = k.family; }
                String dbHit = db == null ? null : db.findHash(h[1]);
                if (dbHit != null) { a.add(Verdict.Level.MALWARE, 100, "Fișierul aplicației este identic cu un malware cunoscut: " + dbHit); a.confirmed = true; a.src(KiraDatabase.sourceName(db.hashSource(h[1]))); }
            }
            List<String> certs = AppScanner.certHashes(p);
            for (String cert : certs) {
                String bad = db == null ? null : db.findCert(cert);
                if (bad != null) { a.add(Verdict.Level.MALWARE, 90, "Semnată cu un certificat folosit de malware: " + bad); a.confirmed = true; a.src(KiraDatabase.sourceName(db.certSource(cert))); }
                if (def.aospCert(cert) != null) dev.testKeySystemApps++;
            }
            // contacted a known backdoor server (DNS log of the web filter, when "domenii per aplicație" is on)
            for (DnsLog.Entry e : dns.forUid(ai.uid)) {
                SystemDefense.Ioc d = def.domain(e.domain);
                if (d != null) {
                    String[] same = pm.getPackagesForUid(ai.uid);
                    if (same != null && same.length > 1) {      // several system apps share one identity: Android does not say which one asked
                        a.add(Verdict.Level.SUSPICIOUS, 50, "Una dintre cele " + same.length + " aplicații de sistem care folosesc aceeași identitate cu ea a încercat să contacteze " + e.domain
                            + ", server al " + d.text() + ". Android nu spune care.");
                        a.src(d.source); if (family == null) family = d.family;
                        continue;
                    }
                    a.add(Verdict.Level.MALWARE, 95, "A încercat să contacteze " + e.domain + " (" + e.count + " ori), server al " + d.text() + ".");
                    a.confirmed = true; a.src(d.source); if (family == null) family = d.family;
                }
            }
            // a lot of data sent in the background by a system app that should be quiet
            NetworkUsage.Stats s = ai.uid >= 10000 ? net.get(ai.uid) : null;
            if (s != null && !busyOk(p.packageName) && (s.bgTx > 100L * 1024 * 1024 || s.nightTx > 30L * 1024 * 1024))
                a.add(Verdict.Level.INFO, 20, "Aplicație de sistem care a trimis multe date în fundal în ultimele 7 zile (↑ " + NetworkUsage.size(s.bgTx)
                    + " în fundal, ↑ " + NetworkUsage.size(s.nightTx) + " noaptea). Poate fi normal (sincronizare, actualizări), dar backdoor-urile de "
                    + "firmware fac exact asta. Dacă nu știi ce e, verific-o cu „Deschide în Setări”.");
            if (a.level != Verdict.Level.CLEAN) {
                a.capabilities = SystemDefense.disableSteps(label, p.packageName, family);
                a.headline = a.level == Verdict.Level.MALWARE ? "Aplicație de sistem infectată" : null;
                res.apps.add(a);
            }
        }
        ce.apply();

        // ---- 3. device health
        SystemDefense.Health h = SystemDefense.health(dev);
        v.items.addAll(h.rows);
        for (Verdict a : res.apps) if (a.level == Verdict.Level.MALWARE) {
            v.add(Verdict.Level.MALWARE, 100, "Aplicație de sistem infectată: " + a.target + " (" + a.detail.split(" ")[0] + ").");
            v.confirmed = true;
        }
        if (h.score < 60) v.add(Verdict.Level.INFO, 100 - h.score, "Scor de securitate al dispozitivului: " + h.score + "/100 (" + String.join("; ", h.minus) + ").");
        v.capabilities = "Am verificat " + res.checkedApps + " aplicații preinstalate și " + res.checkedLibs + " biblioteci/fișiere de sistem"
            + (res.unreadable > 0 ? " (" + res.unreadable + " nu pot fi citite fără root)" : "") + " cu " + def.size() + " indicatori publici "
            + "(Keenadu, Triada, GhostBroker și alte familii). Model: " + model + ", Android " + Build.VERSION.RELEASE
            + ", actualizare de securitate " + Build.VERSION.SECURITY_PATCH + ".\n\n"
            + "Ce poate și ce nu poate Kira: fără root, Kira citește ce Android lasă oricărei aplicații (aplicațiile preinstalate, bibliotecile publice "
            + "din /system, proprietățile sistemului). Nu poate șterge sau repara partiția de sistem; poate bloca serverele backdoor-urilor în filtrul web, "
            + "te ajută să dezactivezi aplicația infectată și îți spune pașii următori.";
        if (v.level == Verdict.Level.CLEAN)
            v.headline = h.score >= 80 ? "Sistemul arată curat" : "Sistem curat, dar cu puncte slabe";
        res.device = v;

        // ---- 4. save (not after a cancelled run: a half check must not hide earlier findings)
        if (pr != null && pr.cancelled()) return res;
        List<Verdict> store = new ArrayList<Verdict>();
        if (v.level != Verdict.Level.CLEAN) store.add(v);
        store.addAll(res.apps);
        FindingsStore.save(c, "system", store);
        Prefs.of(c).edit()
            .putInt("device_score", h.score)
            .putString("device_minus", String.join("\n", h.minus))
            .putLong("system_check_at", System.currentTimeMillis()).apply();
        return res;
    }

    private static boolean busyOk(String pkg) {
        for (String b : BUSY_OK) if (b.endsWith(".") ? pkg.startsWith(b) : pkg.equals(b)) return true;
        return false;
    }

    /** {md5, sha256} of a readable file, or null. */
    static String[] hashes(File f) {
        if (!f.canRead() || f.length() > 1024L * 1024 * 1024) return null;
        try (InputStream in = new FileInputStream(f)) {
            MessageDigest md5 = MessageDigest.getInstance("MD5"), sha = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[65536]; int k;
            while ((k = in.read(buf)) != -1) { md5.update(buf, 0, k); sha.update(buf, 0, k); }
            return new String[]{Hashing.hex(md5.digest()), Hashing.hex(sha.digest())};
        } catch (Exception e) { return null; }
    }
}
