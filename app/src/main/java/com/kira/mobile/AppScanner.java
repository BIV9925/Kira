package com.kira.mobile;

import android.Manifest;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.InstallSourceInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.content.pm.ServiceInfo;
import android.content.pm.ActivityInfo;
import android.content.pm.Signature;
import android.os.Build;
import android.provider.Telephony;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Offline app scanner. Order of checks:
 *  1. signatures (APK SHA-256, signing certificate, package name) from the local database
 *  2. content rules over dex / native / web code inside the APK
 *  3. behaviour heuristics built from what the app declares (permissions, services, install source)
 * Permissions alone never make an app "malware": only combinations typical of known malware families count.
 */
public final class AppScanner {
    private static final long MAX_HASH_BYTES = 400L * 1024 * 1024;
    private static final long MAX_CONTENT_BYTES = 24L * 1024 * 1024;
    private static final Set<String> STORES = new HashSet<String>(Arrays.asList(
        "com.android.vending", "com.google.android.feedback", "com.sec.android.app.samsungapps",
        "com.huawei.appmarket", "com.xiaomi.market", "com.xiaomi.mipicks", "com.heytap.market", "com.oppo.market",
        "com.bbk.appstore", "com.amazon.venezia", "org.fdroid.fdroid", "com.aurora.store",
        "app.grapheneos.apps", "app.accrescent.client", "com.looker.droidify", "com.machiav3lli.fdroid", "org.fdroid.basic",
        "com.google.android.packageinstaller.restore", "com.android.managedprovisioning", "com.google.android.apps.restore"));

    public static final int PM_FLAGS = PackageManager.GET_PERMISSIONS | PackageManager.GET_SERVICES
        | PackageManager.GET_RECEIVERS | PackageManager.GET_ACTIVITIES
        | (Build.VERSION.SDK_INT >= 28 ? PackageManager.GET_SIGNING_CERTIFICATES : PackageManager.GET_SIGNATURES);

    private final Context context;
    private final PackageManager pm;
    private final KiraDatabase db;
    private final ContentRules rules;
    private final ScanCache cache;
    /** Set by "Oprește scanarea": the current app stops being read immediately. */
    volatile boolean cancelled;
    private final StreamFeeder.Cancel cancelCheck = new StreamFeeder.Cancel() { @Override public boolean cancelled() { return cancelled; } };

    public AppScanner(Context c) {
        context = c.getApplicationContext();
        pm = context.getPackageManager();
        db = KiraDatabase.get(context);
        rules = ContentRules.get(context);
        cache = ScanCache.get(context);
    }

    /** Apps the user can see and that are worth scanning (user apps + updated system apps). */
    public List<PackageInfo> installedApps(boolean includeSystem) {
        List<PackageInfo> all;
        try { all = pm.getInstalledPackages(PM_FLAGS); }
        catch (Exception e) { all = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS); }
        List<PackageInfo> out = new ArrayList<PackageInfo>();
        for (PackageInfo p : all) {
            if (p.applicationInfo == null || context.getPackageName().equals(p.packageName)) continue;
            boolean system = (p.applicationInfo.flags & ApplicationInfo.FLAG_SYSTEM) != 0
                && (p.applicationInfo.flags & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0;
            if (system && !includeSystem) continue;
            out.add(p);
        }
        return out;
    }

    public PackageInfo installed(String pkg) {
        try { return pm.getPackageInfo(pkg, PM_FLAGS); } catch (Exception e) { return null; }
    }

    public Verdict scanInstalled(PackageInfo p) {
        String path = p.applicationInfo == null ? null : p.applicationInfo.sourceDir;
        return analyze(p, path, true);
    }

    /** Scans an APK file that is not installed (downloaded, shared, found by the file scanner). */
    public Verdict scanArchive(File apk, String displayName) {
        PackageInfo p = null;
        try { p = pm.getPackageArchiveInfo(apk.getPath(), PM_FLAGS); } catch (Exception ignored) {}
        if (p == null) {
            Verdict v = new Verdict();
            v.target = displayName; v.detail = "Fișier APK";
            v.add(Verdict.Level.INFO, 15, "Pachetul nu poate fi citit de Android (APK corupt sau modificat intenționat).");
            v.limited = true;
            contentScan(apk.getPath(), v, null, false);
            return v;
        }
        if (p.applicationInfo != null) {
            p.applicationInfo.sourceDir = apk.getPath();
            p.applicationInfo.publicSourceDir = apk.getPath();
        }
        Verdict v = analyze(p, apk.getPath(), false);
        if (displayName != null) v.target = displayName + "  (" + v.target + ")";
        return v;
    }

    private Verdict analyze(PackageInfo p, String apkPath, boolean installed) {
        Verdict v = new Verdict();
        ApplicationInfo ai = p.applicationInfo;
        String label = p.packageName;
        try { if (ai != null) label = String.valueOf(ai.loadLabel(pm)); } catch (Exception ignored) {}
        v.target = label;
        v.detail = p.packageName + (p.versionName != null ? "  v" + p.versionName : "");
        boolean system = ai != null && (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
        List<String> certs = certHashes(p);
        String firstCert = certs.isEmpty() ? "" : certs.get(0);
        if (installed && isUserTrusted(p.packageName, firstCert)) {
            v.reasons.add("Marcată de tine ca aplicație de încredere (se ignoră cât timp semnătura rămâne aceeași).");
            return v;
        }
        // Preinstalled apps and apps from an official store are already vetted by the OS vendor / store.
        // For them only hard signatures from the database count; heuristics would only produce false alarms.
        boolean fromStore = installed && !isSideloaded(p.packageName);
        boolean preinstalled = installed && !fromStore && (system || isOemPreinstall(p, certs));
        boolean trustedSource = fromStore || preinstalled;

        // ---- 1. signatures
        String hit = db.findPackage(p.packageName);
        if (hit != null) { v.add(Verdict.Level.MALWARE, 90, "Numele pachetului apare în baza de malware: " + hit); v.src(KiraDatabase.sourceName(db.packageSource(p.packageName))); }
        for (String cert : certs) {
            String c = db.findCert(cert);
            if (c != null) { v.add(Verdict.Level.MALWARE, 90, "Semnat cu un certificat folosit de malware: " + c); v.src(KiraDatabase.sourceName(db.certSource(cert))); }
        }
        boolean debugSigned = !trustedSource && isDebugCert(p);
        String cacheKey = ENGINE + ":" + p.packageName + "@" + p.lastUpdateTime;
        String cached = installed ? cache.get(cacheKey) : null;
        String sha = null; Set<String> ruleIds = new HashSet<String>(); boolean nestedApk = false;
        if (cached != null && cached.startsWith(rules.version() + "|")) {
            String[] parts = cached.split("\\|", -1);
            sha = parts[1].isEmpty() ? null : parts[1];
            for (String id : parts[2].split(",")) if (!id.isEmpty()) ruleIds.add(id);
            nestedApk = "1".equals(parts[3]);
            v.limited = "1".equals(parts[4]);
        } else if (apkPath != null) {
            File f = new File(apkPath);
            if (f.length() <= MAX_HASH_BYTES) {
                try (InputStream in = new FileInputStream(f)) { sha = cancelled ? null : Hashing.sha256(in, null, null, null); }
                catch (Exception e) { v.limited = true; }
            } else v.limited = true;
            // Store apps: signatures only (the store already reviews them). Preinstalled: only the serious rules (below).
            if (!fromStore) {
                boolean[] nested = new boolean[1];
                ruleIds = contentScan(apkPath, v, nested, true);
                nestedApk = nested[0];
            }
            if (installed && !cancelled) {
                StringBuilder ids = new StringBuilder();
                for (String id : ruleIds) ids.append(id).append(',');
                cache.put(cacheKey, rules.version() + "|" + (sha == null ? "" : sha) + "|" + ids + "|"
                    + (nestedApk ? "1" : "0") + "|" + (v.limited ? "1" : "0"));
            }
        }
        v.sha256 = sha;
        if (sha != null) {
            String h = db.findHash(sha);
            if (h != null) { v.add(Verdict.Level.MALWARE, 100, "Fișierul aplicației este identic cu un malware cunoscut: " + h); v.src(KiraDatabase.sourceName(db.hashSource(sha))); }
        }

        // ---- 2. content rules
        int infoRules = 0;
        List<String> infoText = new ArrayList<String>();
        boolean hasLauncherIcon = !installed || hasLauncher(p, true);
        if (!ruleIds.isEmpty()) v.src(Verdict.SRC_RULES);
        for (ContentRules.Rule r : ruleObjects(ruleIds)) {
            boolean miner = r.id.startsWith("MINER");
            if (preinstalled) {
                // Manufacturer apps legitimately contain many "risky" APIs; only serious, specific rules count.
                if (miner || SERIOUS.contains(r.id))
                    v.add(Verdict.Level.SUSPICIOUS, 50, r.description + " (în aplicație preinstalată — verifică cu producătorul)");
                continue;
            }
            if (miner && hasLauncherIcon && declaresMining(p, v.target)) {
                v.add(Verdict.Level.INFO, 30, "Minează criptomonede (declarat): aplicația spune deschis ce face. Consumă baterie și procesor.");
                continue;
            }
            if ("malware".equals(r.severity)) v.add(Verdict.Level.MALWARE, 90, miner ? r.description + (hasLauncherIcon ? "" : " — și aplicația nu are iconiță (ascunsă)") : r.description);
            else if ("suspicious".equals(r.severity)) v.add(Verdict.Level.SUSPICIOUS, 35, r.description);
            else { infoRules++; infoText.add(r.description); }
        }

        // ---- 3. behaviour heuristics: only for apps from outside official stores
        if (trustedSource) {
            v.capabilities = fromStore ? "Instalată dintr-un magazin oficial: verificată după semnături (hash, certificat, pachet)."
                : "Aplicație preinstalată de producător: verificată după semnături și reguli grave (mineri, interceptare SMS, root, exfiltrare).";
            finish(v);
            return v;
        }
        Set<String> perms = new HashSet<String>();
        if (p.requestedPermissions != null) perms.addAll(Arrays.asList(p.requestedPermissions));
        boolean accessibility = hasService(p, Manifest.permission.BIND_ACCESSIBILITY_SERVICE);
        boolean notifListener = hasService(p, Manifest.permission.BIND_NOTIFICATION_LISTENER_SERVICE);
        boolean deviceAdmin = hasReceiver(p, Manifest.permission.BIND_DEVICE_ADMIN);
        boolean smsRead = perms.contains(Manifest.permission.READ_SMS) || perms.contains(Manifest.permission.RECEIVE_SMS);
        boolean smsSend = perms.contains(Manifest.permission.SEND_SMS);
        boolean overlay = perms.contains(Manifest.permission.SYSTEM_ALERT_WINDOW);
        boolean installs = perms.contains(Manifest.permission.REQUEST_INSTALL_PACKAGES);
        boolean location = perms.contains(Manifest.permission.ACCESS_FINE_LOCATION) || perms.contains(Manifest.permission.ACCESS_BACKGROUND_LOCATION);
        boolean mic = perms.contains(Manifest.permission.RECORD_AUDIO);
        boolean camera = perms.contains(Manifest.permission.CAMERA);
        boolean calls = perms.contains(Manifest.permission.READ_CALL_LOG) || perms.contains(Manifest.permission.PROCESS_OUTGOING_CALLS);
        boolean hidden = !hasLauncher(p, installed);
        int target = ai == null ? 0 : ai.targetSdkVersion;
        boolean sideloaded = !installed || isSideloaded(p.packageName);
        boolean defaultSms = installed && p.packageName.equals(Telephony.Sms.getDefaultSmsPackage(context));

        List<String> caps = new ArrayList<String>();
        if (accessibility) caps.add("Accesibilitate (poate vedea și controla ecranul)");
        if (notifListener) caps.add("citește notificările");
        if (deviceAdmin) caps.add("administrator dispozitiv");
        if (smsRead) caps.add("citește SMS");
        if (smsSend) caps.add("trimite SMS");
        if (overlay) caps.add("ferestre peste alte aplicații");
        if (installs) caps.add("poate instala alte aplicații");
        if (calls) caps.add("jurnal apeluri");
        if (location) caps.add("locație");
        if (mic) caps.add("microfon");
        if (camera) caps.add("cameră");
        if (hidden) caps.add("fără iconiță în meniu");

        String src = installed ? (sideloaded ? "instalată din afara unui magazin oficial" : "instalată dintr-un magazin oficial") : "fișier APK neinstalat";
        int pts = sideloaded ? 1 : 0;

        if (accessibility && (overlay || smsRead))
            v.add(sideloaded ? Verdict.Level.SUSPICIOUS : Verdict.Level.INFO, sideloaded ? 45 : 12,
                "Combinația Accesibilitate + " + (overlay ? "ferestre suprapuse" : "citire SMS")
                    + " este semnătura tipică a troienilor bancari (" + src + ").");
        if (smsRead && (smsSend || ruleIds.contains("TELEGRAM_C2")) && !defaultSms)
            v.add(sideloaded ? Verdict.Level.SUSPICIOUS : Verdict.Level.INFO, sideloaded ? 35 : 10,
                "Citește și trimite SMS-uri fără să fie aplicația de mesaje implicită (risc de furt de coduri/abonamente premium).");
        if ((accessibility || notifListener) && location && (mic || camera) && hidden)
            v.add(Verdict.Level.SUSPICIOUS, 45 + 10 * pts, "Profil de aplicație spion (stalkerware): ascunsă, cu acces la ecran/notificări, locație și " + (mic ? "microfon" : "cameră") + ".");
        if (installs && hidden && sideloaded)
            v.add(Verdict.Level.SUSPICIOUS, 30, "Aplicație ascunsă care poate instala alte aplicații (dropper).");
        if (deviceAdmin && sideloaded && (overlay || hidden))
            v.add(Verdict.Level.SUSPICIOUS, 35, "Cere drepturi de administrator și se ascunde/se suprapune (tipic ransomware care blochează telefonul).");
        if (sideloaded && target > 0 && target < 23)
            v.add(Verdict.Level.INFO, 10, "Construită pentru Android vechi (API " + target + ") ca să primească permisiuni fără să le ceară.");

        if (nestedApk && sideloaded)
            v.add(Verdict.Level.INFO, 10, "Conține o altă aplicație (APK) ascunsă în interior.");
        if (infoRules > 0) {
            if (sideloaded && infoRules >= 2) v.add(Verdict.Level.SUSPICIOUS, 15 + 5 * infoRules, "Cod cu mai multe comportamente riscante: " + join(infoText));
            else for (String t : infoText) v.add(Verdict.Level.INFO, 3, t);
        }
        if (debugSigned) caps.add("semnată cu cheie de dezvoltare (normal pentru aplicațiile compilate de tine)");
        if (!caps.isEmpty()) v.capabilities = "Acces sensibil: " + join(caps) + ". Sursă: " + src + ".";
        else v.capabilities = "Sursă: " + src + ".";
        finish(v);
        if (v.level != Verdict.Level.CLEAN && v.level != Verdict.Level.ERROR && v.isThreat() && !v.sources.contains(Verdict.SRC_RULES)) v.src(Verdict.SRC_HEURISTIC);
        else if (v.level == Verdict.Level.INFO && v.sources.isEmpty()) v.src(Verdict.SRC_HEURISTIC);
        return v;
    }

    private static final int ENGINE = 5;
    private static final Set<String> SERIOUS = new HashSet<String>(Arrays.asList("SMS_INTERCEPT", "ROOT_PERSIST", "TELEGRAM_C2"));

    /** A miner that says what it is (name / package) and has an icon is a choice of the user, not a hidden infection. */
    private static boolean declaresMining(PackageInfo p, String label) {
        String s = (p.packageName + " " + label).toLowerCase(Locale.ROOT);
        return s.matches(".*(miner|mining|xmr|monero|verus|crypto|hash ?rate|bitcoin|btc|eth|doge).*");
    }

    private boolean isUserTrusted(String pkg, String cert) {
        return Prefs.of(context).getStringSet("trusted_apps", new HashSet<String>()).contains(pkg + "|" + cert);
    }

    /** "Ignore": the app is skipped until it is re-signed with another key. */
    public void trust(String pkg) {
        PackageInfo p = installed(pkg);
        if (p == null) return;
        List<String> c = certHashes(p);
        Set<String> set = new HashSet<String>(Prefs.of(context).getStringSet("trusted_apps", new HashSet<String>()));
        set.add(pkg + "|" + (c.isEmpty() ? "" : c.get(0)));
        Prefs.of(context).edit().putStringSet("trusted_apps", set).apply();
    }

    public static void clearTrusted(Context c) { Prefs.of(c).edit().remove("trusted_apps").apply(); }

    private void finish(Verdict v) {
        if (v.level == Verdict.Level.INFO && v.riskScore >= 60) v.level = Verdict.Level.SUSPICIOUS;
    }

    /** Feeds dex / native / script entries of the archive to the rule engine. */
    private Set<String> contentScan(String apkPath, Verdict v, boolean[] nestedApk, boolean archiveOnly) {
        Set<String> ids = new HashSet<String>();
        ContentRules.Matcher m = rules.newMatcher();
        long budget = MAX_CONTENT_BYTES;
        try (ZipFile zip = new ZipFile(apkPath)) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements() && budget > 0) {
                ZipEntry e = en.nextElement();
                String n = e.getName().toLowerCase(Locale.ROOT);
                if (nestedApk != null && (n.endsWith(".apk") || n.endsWith(".jar") && n.startsWith("assets/"))) nestedApk[0] = true;
                // Only compiled code: web assets inside apps (help pages, blocklists, login forms) are not evidence.
                if (!(n.endsWith(".dex") || n.endsWith(".so"))) continue;
                if (cancelled) break;
                try (InputStream in = zip.getInputStream(e)) { budget -= StreamFeeder.feed(m, in, budget, cancelCheck); }
            }
            if (budget <= 0) v.limited = true;
        } catch (Exception e) {
            v.limited = true;
            if (!archiveOnly) {
                try (InputStream in = new FileInputStream(apkPath)) { StreamFeeder.feed(m, in, MAX_CONTENT_BYTES, cancelCheck); }
                catch (Exception ignored) {}
            }
        }
        for (ContentRules.Rule r : m.matches()) if (!"file".equals(r.scope)) ids.add(r.id);
        return ids;
    }

    private List<ContentRules.Rule> ruleObjects(Set<String> ids) {
        List<ContentRules.Rule> out = new ArrayList<ContentRules.Rule>();
        if (ids.isEmpty()) return out;
        for (ContentRules.Rule r : rules.all()) if (ids.contains(r.id)) out.add(r);
        return out;
    }

    private boolean hasService(PackageInfo p, String permission) {
        if (p.services == null) return false;
        for (ServiceInfo s : p.services) if (permission.equals(s.permission)) return true;
        return false;
    }

    private boolean hasReceiver(PackageInfo p, String permission) {
        if (p.receivers == null) return false;
        for (ActivityInfo r : p.receivers) if (permission.equals(r.permission)) return true;
        return false;
    }

    private boolean hasLauncher(PackageInfo p, boolean installed) {
        if (installed) {
            if (pm.getLaunchIntentForPackage(p.packageName) != null) return true;
            Intent i = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER).setPackage(p.packageName);
            List<ResolveInfo> r = pm.queryIntentActivities(i, 0);
            return r != null && !r.isEmpty();
        }
        return true; // cannot resolve intents of a non-installed archive; do not penalise
    }

    @SuppressWarnings("deprecation")
    private Set<String> systemCerts;
    private long setupTime = -1;

    /**
     * Apps the manufacturer installs at first boot (Xiaomi "data-app", Amazon, WPS…) are not flagged as
     * system apps and have no installer. They are recognised when they share a signing certificate with a
     * real system app, or were installed together with the OS during initial setup.
     */
    private boolean isOemPreinstall(PackageInfo p, List<String> certs) {
        String installer = installerOf(p.packageName);
        if (installer != null && !installer.equals("android")) return false;
        if (systemCerts == null) {
            systemCerts = new HashSet<String>();
            try {
                for (PackageInfo s : pm.getInstalledPackages(PM_FLAGS))
                    if (s.applicationInfo != null && (s.applicationInfo.flags & ApplicationInfo.FLAG_SYSTEM) != 0)
                        systemCerts.addAll(certHashes(s));
                setupTime = pm.getPackageInfo("android", 0).firstInstallTime;
            } catch (Exception ignored) {}
        }
        for (String c : certs) if (systemCerts.contains(c)) return true;
        return setupTime > 0 && p.firstInstallTime > 0 && p.firstInstallTime - setupTime < 6L * 3600 * 1000;
    }

    @SuppressWarnings("deprecation")
    private String installerOf(String pkg) {
        try {
            if (Build.VERSION.SDK_INT >= 30) return pm.getInstallSourceInfo(pkg).getInstallingPackageName();
            return pm.getInstallerPackageName(pkg);
        } catch (Exception e) { return null; }
    }

    private boolean isSideloaded(String pkg) {
        String installer = null;
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                InstallSourceInfo s = pm.getInstallSourceInfo(pkg);
                installer = s.getInstallingPackageName();
            } else installer = pm.getInstallerPackageName(pkg);
        } catch (Exception ignored) {}
        return installer == null || !STORES.contains(installer);
    }

    @SuppressWarnings("deprecation")
    private static Signature[] signatures(PackageInfo p) {
        if (Build.VERSION.SDK_INT >= 28 && p.signingInfo != null) {
            return p.signingInfo.hasMultipleSigners() ? p.signingInfo.getApkContentsSigners() : p.signingInfo.getSigningCertificateHistory();
        }
        return p.signatures == null ? new Signature[0] : p.signatures;
    }

    public static List<String> certHashes(PackageInfo p) {
        List<String> out = new ArrayList<String>();
        for (Signature s : signatures(p)) if (s != null) out.add(Hashing.sha256(s.toByteArray()));
        return out;
    }

    private static boolean isDebugCert(PackageInfo p) {
        try {
            for (Signature s : signatures(p)) {
                X509Certificate c = (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(s.toByteArray()));
                if (c.getSubjectX500Principal().getName().contains("CN=Android Debug")) return true;
            }
        } catch (Exception ignored) {}
        return false;
    }

    private static String join(List<String> parts) {
        StringBuilder b = new StringBuilder();
        for (String s : parts) { if (b.length() > 0) b.append("; "); b.append(s); }
        return b.toString();
    }
}
