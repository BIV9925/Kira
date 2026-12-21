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
import java.util.Collections;
import java.util.Comparator;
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
    private final YaraLite yara;
    private final ScanCache cache;
    /** Set by "Oprește scanarea": the current app stops being read immediately. */
    volatile boolean cancelled;
    private final StreamFeeder.Cancel cancelCheck = new StreamFeeder.Cancel() { @Override public boolean cancelled() { return cancelled; } };

    public AppScanner(Context c) {
        context = c.getApplicationContext();
        pm = context.getPackageManager();
        db = KiraDatabase.get(context);
        rules = ContentRules.get(context);
        yara = ContentRules.yara(context);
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
            v.incomplete(Verdict.Status.CORRUPT, null);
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

    /** 2.6.0: also reads the app's code for tracker SDKs (single-app analysis, APK files). Off for the full phone scan (speed). */
    public boolean withTrackers;

    private Verdict analyze(PackageInfo p, String apkPath, boolean installed) {
        boolean[] heuristics = new boolean[1];
        Verdict v = analyzeCore(p, apkPath, installed, heuristics);
        v.kind = "app";
        try { addPrivacy(p, apkPath, installed, v, heuristics[0]); } catch (Throwable ignored) {}
        return v;
    }

    private Verdict analyzeCore(PackageInfo p, String apkPath, boolean installed, boolean[] heuristics) {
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
        if (isKiraItself(p, certs)) {
            v.reasons.add("Aceasta este chiar aplicația Kira, semnată cu aceeași cheie ca Kira instalată pe telefon. "
                + "Regulile și semnăturile din ea sunt baza de detecție a lui Kira, nu cod periculos.");
            v.capabilities = permissionReport(p, installed);
            return v;
        }
                if (KnowledgePacks.allowedPackage(context, p.packageName, firstCert)) {
            v.reasons.add("Marcată ca sigură de pachetul de cunoștințe Kira (excepție anti-fals-pozitiv).");
            v.capabilities = permissionReport(p, installed);
            return v;
        }
        // Preinstalled apps and apps from an official store are already vetted by the OS vendor / store.
        // For them only hard signatures from the database count; heuristics would only produce false alarms.
        boolean fromStore = installed && !isSideloaded(p.packageName);
        boolean preinstalled = installed && !fromStore && (system || isOemPreinstall(p, certs));
        boolean trustedSource = fromStore || preinstalled;

        // ---- 1. signatures
        String hit = db.findPackage(p.packageName);
        if (hit != null) { v.add(Verdict.Level.MALWARE, 90, "Numele pachetului apare în baza de malware: " + hit); v.confirmed = true; v.src(KiraDatabase.sourceName(db.packageSource(p.packageName))); }
        for (String cert : certs) {
            String c = db.findCert(cert);
            if (c != null) { v.add(Verdict.Level.MALWARE, 90, "Semnat cu un certificat folosit de malware: " + c); v.confirmed = true; v.src(KiraDatabase.sourceName(db.certSource(cert))); }
        }
        boolean debugSigned = !trustedSource && isDebugCert(p);
        String cacheKey = ENGINE + ":" + p.packageName + "@" + p.lastUpdateTime;
        String ruleVersion = rules.version() + "/" + yara.size();
        String cached = installed ? cache.get(cacheKey) : null;
        String sha = null; Set<String> ruleIds = new HashSet<String>(); boolean nestedApk = false;
        boolean[] minerFiles = new boolean[2];   // [0] XMRig/miner executable file inside, [1] miner library inside
        if (cached != null && cached.startsWith(ruleVersion + "|")) {
            String[] parts = cached.split("\\|", -1);
            sha = parts[1].isEmpty() ? null : parts[1];
            for (String id : parts[2].split(",")) if (!id.isEmpty()) ruleIds.add(id);
            nestedApk = "1".equals(parts[3]);
            v.limited = "1".equals(parts[4]);
            if (parts.length > 5) { minerFiles[0] = parts[5].contains("e"); minerFiles[1] = parts[5].contains("l"); }
        } else if (apkPath != null) {
            File f = new File(apkPath);
            if (f.length() <= MAX_HASH_BYTES) {
                try (InputStream in = new FileInputStream(f)) { sha = cancelled ? null : Hashing.sha256(in, null, null, null); }
                catch (Exception e) { v.limited = true; }
            } else v.limited = true;
            // Store apps: signatures only (the store already reviews them). Preinstalled: only the serious rules (below).
            if (!fromStore) {
                boolean[] nested = new boolean[3];
                ruleIds = contentScan(apkPath, v, nested, true);
                nestedApk = nested[0]; minerFiles[0] = nested[1]; minerFiles[1] = nested[2];
            }
            if (installed && !cancelled) {
                StringBuilder ids = new StringBuilder();
                for (String id : ruleIds) ids.append(id).append(',');
                cache.put(cacheKey, ruleVersion + "|" + (sha == null ? "" : sha) + "|" + ids + "|"
                    + (nestedApk ? "1" : "0") + "|" + (v.limited ? "1" : "0") + "|" + (minerFiles[0] ? "e" : "") + (minerFiles[1] ? "l" : ""));
            }
        }
        v.sha256 = sha;
        if (sha != null) {
            String h = db.findHash(sha);
            if (h != null) { v.add(Verdict.Level.MALWARE, 100, "Fișierul aplicației este identic cu un malware cunoscut: " + h); v.confirmed = true; v.src(KiraDatabase.sourceName(db.hashSource(sha))); }
            SystemDefense.Ioc ioc = SystemDefense.get(context).hash(sha);   // 2.7.0: GhostBroker & co. (public indicators)
            if (ioc != null && h == null) { v.add(Verdict.Level.MALWARE, 100, "Fișierul aplicației este identic cu un malware cunoscut: " + ioc.text()); v.confirmed = true; v.src(ioc.source); }
        }

        // ---- 2. content rules
        int infoRules = 0;
        List<String> infoText = new ArrayList<String>();
        boolean hasLauncherIcon = !installed || hasLauncher(p, true);
        if (!ruleIds.isEmpty()) v.src(Verdict.SRC_RULES);
        String minerWhat = minerFiles[0] ? "conține programul de minat (executabil de minat Monero sau similar)"
            : minerFiles[1] ? "conține o bibliotecă de minat (Monero sau similar)" : "conține cod de minat criptomonede";
        boolean minerDone = false;
        for (ContentRules.Rule r : ruleObjects(ruleIds)) {
            boolean miner = r.id.startsWith("MINER");
            if (miner && minerDone) continue;
            if (preinstalled) {
                // Manufacturer apps legitimately contain many "risky" APIs; only serious, specific rules count.
                if (miner || SERIOUS.contains(r.id))
                    v.add(Verdict.Level.SUSPICIOUS, 50, r.description + " (în aplicație preinstalată — verifică cu producătorul)");
                minerDone |= miner;
                continue;
            }
            if (miner) {
                minerDone = true;
                // 2.4.0: a miner the user chose (says what it is, has an icon) is not malware; a hidden one is.
                if (hasLauncherIcon && declaresMining(p, v.target)) {
                    v.add(Verdict.Level.INFO, 20, "Miner instalat voluntar: aplicația spune deschis că minează criptomonede și " + minerWhat
                        + ". Nu e malware, dar consumă procesor, baterie și se încălzește telefonul.");
                    v.category = "Miner instalat voluntar (declarat)";
                } else if (!hasLauncherIcon) {
                    v.add(Verdict.Level.MALWARE, 90, "Miner ascuns: " + minerWhat + ", iar aplicația nu are iconiță în meniu (se ascunde).");
                    v.category = "Miner ascuns, neautorizat";
                } else {
                    v.add(Verdict.Level.SUSPICIOUS, 60, "Miner nedeclarat: " + minerWhat + ", deși numele aplicației nu spune că minează. Dacă nu ai instalat-o pentru minat, dezinstaleaz-o.");
                    v.category = "Miner nedeclarat";
                }
                continue;
            }
            if ("malware".equals(r.severity)) v.add(Verdict.Level.MALWARE, 90, r.description);
            else if ("suspicious".equals(r.severity)) v.add(Verdict.Level.SUSPICIOUS, 35, r.description);
            else { infoRules++; infoText.add(r.description); }
        }
        for (YaraLite.Rule y : yaraObjects(ruleIds)) {
            String text = y.description + " (regula YARA " + y.name + ")";
            if (preinstalled) { if ("malware".equals(y.severity)) v.add(Verdict.Level.SUSPICIOUS, 50, text + " (în aplicație preinstalată)"); continue; }
            if ("malware".equals(y.severity)) v.add(Verdict.Level.MALWARE, 90, text);
            else if ("suspicious".equals(y.severity)) v.add(Verdict.Level.SUSPICIOUS, 35, text);
            else { infoRules++; infoText.add(y.description); }
            v.src(ContentAnalyzer.SRC_YARA);
        }

        // ---- 3. behaviour heuristics: only for apps from outside official stores
        if (trustedSource) {
            v.capabilities = (fromStore ? "Instalată dintr-un magazin oficial: verificată după semnături (hash, certificat, pachet)."
                : "Aplicație preinstalată de producător: verificată după semnături și reguli grave (mineri, interceptare SMS, root, exfiltrare).")
                + "\n\n" + permissionReport(p, installed);
            finish(v);
            return v;
        }
        heuristics[0] = true;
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

        // 2.4.0: a sensitive permission is not proof of malware. A combination counts as "Suspect" only together with
        // another independent sign (hidden icon, administrator rights, installs apps, risky code); alone it is "Atenție".
        boolean codeSign = infoRules > 0 || ruleIds.contains("TELEGRAM_C2") || ruleIds.contains("SMS_INTERCEPT");
        boolean extra = hidden || deviceAdmin || installs || notifListener || codeSign;
        if (accessibility && (overlay || smsRead)) {
            String combo = "Combinația Accesibilitate + " + (overlay ? "ferestre suprapuse" : "citire SMS");
            if (sideloaded && extra)
                v.add(Verdict.Level.SUSPICIOUS, 45, combo + ", împreună cu " + extraText(hidden, deviceAdmin, installs, notifListener, codeSign)
                    + ", este profilul tipic al troienilor bancari (" + src + ").");
            else
                v.add(Verdict.Level.INFO, sideloaded ? 20 : 8, combo + " poate fi folosită de troieni bancari, dar și de aplicații legitime "
                    + "(manageri de parole, automatizări, accesibilitate). Singură nu dovedește nimic; verifică dacă aplicația are nevoie de ele (" + src + ").");
        }
        if (smsRead && smsSend && !defaultSms) {
            if (sideloaded && (ruleIds.contains("TELEGRAM_C2") || ruleIds.contains("SMS_INTERCEPT") || hidden))
                v.add(Verdict.Level.SUSPICIOUS, 40, "Citește și trimite SMS-uri fără să fie aplicația de mesaje implicită"
                    + (hidden ? " și se ascunde" : " și are cod care le retrimite") + " (risc de furt de coduri/abonamente premium).");
            else
                v.add(Verdict.Level.INFO, sideloaded ? 12 : 5, "Citește și trimite SMS-uri. Unele aplicații legitime au nevoie (backup, sănătate, verificare în doi pași); "
                    + "dacă aceasta nu are, retrage permisiunea din Setări.");
        } else if (smsRead && !defaultSms && ruleIds.contains("TELEGRAM_C2") && sideloaded) {
            v.add(Verdict.Level.SUSPICIOUS, 40, "Citește SMS-uri și are cod care trimite date către un bot Telegram (tipic pentru furtul de coduri).");
        }
        if ((accessibility || notifListener) && location && (mic || camera) && hidden)
            v.add(Verdict.Level.SUSPICIOUS, 45 + 10 * pts, "Profil de aplicație spion (stalkerware): ascunsă, cu acces la ecran/notificări, locație și " + (mic ? "microfon" : "cameră") + ".");
        if (installs && hidden && sideloaded)
            v.add(Verdict.Level.SUSPICIOUS, 30, "Aplicație ascunsă care poate instala alte aplicații (dropper).");
        if (deviceAdmin && sideloaded && (overlay || hidden))
            v.add(Verdict.Level.SUSPICIOUS, 35, "Cere drepturi de administrator și se ascunde/se suprapune (tipic ransomware care blochează telefonul).");
        if (sideloaded && target > 0 && target < 23)
            v.add(Verdict.Level.INFO, 10, "Construită pentru Android vechi (API " + target + ") ca să primească permisiuni fără să le ceară.");

        // 2.7.0 GhostBroker-type lure: a trading / investment / crypto app installed from a link instead of a store.
        // The real ones are in the official stores; "invitation only" platforms sent by a new online friend are the
        // classic investment scam, and GhostBroker (fake AuroraEx) roots the phone and streams the screen.
        String investWord = sideloaded ? SystemDefense.investmentWord(v.target, p.packageName) : null;
        if (investWord != null) {
            boolean rootCode = ruleIds.contains("ROOT_EXPLOIT_KERNEL") || ruleIds.contains("ROOT_SELINUX_OFF") || ruleIds.contains("ROOT_EXPLOIT_CVE")
                || ruleIds.contains("SILENT_ACCESSIBILITY") || ruleIds.contains("SILENT_ADMIN");
            boolean capture = perms.contains("android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION");
            v.category = "Aplicație de investiții instalată din afara magazinului";
            if (rootCode || accessibility || deviceAdmin || capture || overlay || hidden)
                v.add(Verdict.Level.SUSPICIOUS, rootCode ? 70 : 50, "Aplicație de investiții/tranzacționare („" + investWord + "”) instalată dintr-un link, nu din magazin, care "
                    + (rootCode ? "conține cod pentru root" : accessibility ? "cere Accesibilitate (poate vedea și controla ecranul)" : capture ? "poate filma ecranul"
                       : deviceAdmin ? "cere drepturi de administrator" : overlay ? "desenează peste alte aplicații" : "își ascunde iconița")
                    + ". Exact așa arată aplicațiile false de investiții (de ex. GhostBroker / „AuroraEx”): îți arată profituri false și îți fură banii și conturile. "
                    + "Nu depune bani; dezinstaleaz-o.");
            else
                v.add(Verdict.Level.INFO, 25, "Aplicație de investiții/tranzacționare („" + investWord + "”) instalată dintr-un link, nu din magazin. Platformele reale sunt în Magazin Play / App Store. "
                    + "Dacă ți-a trimis-o cineva cunoscut pe internet („doar pe bază de invitație”, „profit garantat”), e aproape sigur o înșelătorie.");
        }
        if (nestedApk && sideloaded)
            v.add(Verdict.Level.INFO, 10, "Conține o altă aplicație (APK) ascunsă în interior.");
        if (infoRules > 0) {
            if (sideloaded && infoRules >= 2) v.add(Verdict.Level.SUSPICIOUS, 15 + 5 * infoRules, "Cod cu mai multe comportamente riscante: " + join(infoText));
            else for (String t : infoText) v.add(Verdict.Level.INFO, 3, t);
        }
        if (debugSigned) caps.add("semnată cu cheie de dezvoltare (normal pentru aplicațiile compilate de tine)");
        if (!caps.isEmpty()) v.capabilities = "Acces sensibil: " + join(caps) + ". Sursă: " + src + ".";
        else v.capabilities = "Sursă: " + src + ".";
        v.capabilities += "\n\n" + permissionReport(p, installed);
        finish(v);
        if (v.level != Verdict.Level.CLEAN && v.level != Verdict.Level.ERROR && v.isThreat() && !v.sources.contains(Verdict.SRC_RULES)) v.src(Verdict.SRC_HEURISTIC);
        else if (v.level == Verdict.Level.INFO && v.sources.isEmpty()) v.src(Verdict.SRC_HEURISTIC);
        return v;
    }

    private static final int ENGINE = 6;
    private static final Set<String> SERIOUS = new HashSet<String>(Arrays.asList("SMS_INTERCEPT", "ROOT_PERSIST", "TELEGRAM_C2", "ROOT_EXPLOIT_KERNEL"));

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

    /** Same package name AND signed with the same key as the Kira that is running: a copy of Kira itself
     *  (a fake app cannot have Kira's signature). A different key (e.g. a debug build) gets the normal checks. */
    private boolean isKiraItself(PackageInfo p, List<String> certs) {
        if (!context.getPackageName().equals(p.packageName) || certs.isEmpty()) return false;
        try {
            PackageInfo own = installed(context.getPackageName());
            if (own == null) return false;
            List<String> mine = certHashes(own);
            return !mine.isEmpty() && mine.containsAll(certs) && certs.containsAll(mine);
        } catch (Exception e) { return false; }
    }

    /** Miner program names. Assembled at run time so that Kira's own code (classes.dex) does not contain them as text:
     *  otherwise Kira's APK would match its own miner rule. */
    private static final java.util.regex.Pattern MINER_FILE = java.util.regex.Pattern.compile(".*(" + join("|",
        "xm" + rt("rig"), "xm" + rt("r-stak"), "cpuminer", "minerd", "ccminer", "cgminer", "srbminer", "t-rex", "lolminer", "nbminer") + ").*");
    private static String rt(String s) { return s; }   // not a compile-time constant: javac cannot glue the pieces together
    private static String join(String sep, String... p) { StringBuilder b = new StringBuilder(); for (String x : p) { if (b.length() > 0) b.append(sep); b.append(x); } return b.toString(); }

    /** Feeds dex / native / script entries of the archive to the rule engine. */
    private Set<String> contentScan(String apkPath, Verdict v, boolean[] nestedApk, boolean archiveOnly) {
        Set<String> ids = new HashSet<String>();
        ContentRules.Matcher m = rules.newMatcher();
        YaraLite.Scanner ys = yara.newScanner();
        long fed = 0;
        long budget = MAX_CONTENT_BYTES;
        try (ZipFile zip = new ZipFile(apkPath)) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements() && budget > 0) {
                ZipEntry e = en.nextElement();
                String n = e.getName().toLowerCase(Locale.ROOT);
                if (nestedApk != null && (n.endsWith(".apk") || n.endsWith(".jar") && n.startsWith("assets/"))) nestedApk[0] = true;
                String base = n.substring(n.lastIndexOf('/') + 1);
                if (nestedApk != null && nestedApk.length > 2 && MINER_FILE.matcher(base).matches()) {
                    if (base.endsWith(".so") || base.contains(".so.")) nestedApk[2] = true; else nestedApk[1] = true;
                }
                // Only compiled code: web assets inside apps (help pages, blocklists, login forms) are not evidence.
                if (!(n.endsWith(".dex") || n.endsWith(".so"))) continue;
                if (cancelled) break;
                try (InputStream in = zip.getInputStream(e)) { long k = StreamFeeder.feed(m, ys, in, budget, cancelCheck); budget -= k; fed += k; }
            }
            if (budget <= 0) v.limited = true;
        } catch (Exception e) {
            v.limited = true;
            if (!archiveOnly) {
                try (InputStream in = new FileInputStream(apkPath)) { fed += StreamFeeder.feed(m, ys, in, MAX_CONTENT_BYTES, cancelCheck); }
                catch (Exception ignored) {}
            }
        }
        for (ContentRules.Rule r : m.matches()) if (!"file".equals(r.scope)) ids.add(r.id);
        for (YaraLite.Rule y : ys.matches(fed, new byte[0], 0)) if (!"file".equals(y.scope)) ids.add("Y:" + y.name);
        return ids;
    }

    private List<YaraLite.Rule> yaraObjects(Set<String> ids) {
        List<YaraLite.Rule> out = new ArrayList<YaraLite.Rule>();
        for (YaraLite.Rule y : yara.all()) if (ids.contains("Y:" + y.name)) out.add(y);
        return out;
    }

    private static String extraText(boolean hidden, boolean admin, boolean installs, boolean notif, boolean code) {
        List<String> l = new ArrayList<String>();
        if (hidden) l.add("iconiță ascunsă");
        if (admin) l.add("drepturi de administrator");
        if (installs) l.add("instalarea altor aplicații");
        if (notif) l.add("citirea notificărilor");
        if (code) l.add("cod riscant");
        return join(l).replace("; ", ", ");
    }

    // ------------------------------------------------------------------ permission explanations (2.4.0)

    private static final String[][] PERMS = {
        {"android.permission.READ_SMS", "Citește SMS-urile", "aplicații de mesaje, backup, verificare în doi pași", "poate citi codurile primite de la bancă"},
        {"android.permission.RECEIVE_SMS", "Primește SMS-uri", "aplicații de mesaje, confirmarea automată a codurilor", "poate intercepta codurile bancare"},
        {"android.permission.SEND_SMS", "Trimite SMS-uri", "aplicații de mesaje, alarme de urgență", "poate trimite SMS-uri cu plată (abonamente premium)"},
        {"android.permission.READ_CONTACTS", "Citește contactele", "mesagerie, apeluri, rețele sociale", "poate copia lista ta de contacte"},
        {"android.permission.READ_CALL_LOG", "Jurnalul de apeluri", "aplicații de telefon, blocare spam", "vede pe cine suni și cine te sună"},
        {"android.permission.RECORD_AUDIO", "Microfon", "apeluri, notițe vocale, asistenți", "te poate asculta când e pornită"},
        {"android.permission.CAMERA", "Cameră", "foto, video, scanare coduri", "poate face poze/filmări când e deschisă"},
        {"android.permission.ACCESS_FINE_LOCATION", "Locație exactă", "hărți, livrări, sport, vreme", "știe unde ești"},
        {"android.permission.ACCESS_BACKGROUND_LOCATION", "Locație în fundal", "navigație, urmărirea activității sportive", "știe unde ești și când nu folosești aplicația"},
        {"android.permission.SYSTEM_ALERT_WINDOW", "Ferestre peste alte aplicații", "bule de chat, ecrane plutitoare", "poate acoperi aplicația băncii cu un ecran fals"},
        {"android.permission.REQUEST_INSTALL_PACKAGES", "Instalează alte aplicații", "magazine de aplicații, browsere, actualizatoare", "poate aduce alte aplicații (dropper)"},
        {"android.permission.READ_PHONE_STATE", "Starea telefonului", "aplicații de apel, pauză la apel", "poate afla identificatori ai telefonului"},
        {"android.permission.BODY_SENSORS", "Senzori corporali", "sănătate, ceasuri inteligente", "date despre sănătatea ta"},
        {"android.permission.QUERY_ALL_PACKAGES", "Vede toate aplicațiile instalate", "antivirusuri, launchere", "îți poate afla aplicațiile (bancare etc.)"},
    };

    /**
     * Plain-language list of what the app may access, what it is normally used for and what it could be misused for.
     * A sensitive permission alone is NOT proof of malware (e.g. a health app reading SMS for two-factor codes).
     */
    String permissionReport(PackageInfo p, boolean installed) {
        StringBuilder b = new StringBuilder("Permisiuni sensibile (o permisiune singură NU înseamnă că aplicația e periculoasă):");
        int n = 0;
        Set<String> granted = new HashSet<String>(), requested = new HashSet<String>();
        if (p.requestedPermissions != null) for (int i = 0; i < p.requestedPermissions.length; i++) {
            requested.add(p.requestedPermissions[i]);
            if (p.requestedPermissionsFlags != null && i < p.requestedPermissionsFlags.length
                && (p.requestedPermissionsFlags[i] & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0) granted.add(p.requestedPermissions[i]);
        }
        for (String[] x : PERMS) {
            if (!requested.contains(x[0])) continue;
            n++;
            b.append("\n• ").append(x[1]).append(installed ? (granted.contains(x[0]) ? " (acordată)" : " (cerută, neacordată)") : "")
                .append(": normal pentru ").append(x[2]).append("; risc: ").append(x[3]).append('.');
        }
        String a11y = null, notif = null;
        if (installed) {
            try {
                a11y = android.provider.Settings.Secure.getString(context.getContentResolver(), "enabled_accessibility_services");
                notif = android.provider.Settings.Secure.getString(context.getContentResolver(), "enabled_notification_listeners");
            } catch (Exception ignored) {}
        }
        if (hasService(p, Manifest.permission.BIND_ACCESSIBILITY_SERVICE)) {
            n++;
            boolean on = a11y != null && a11y.contains(p.packageName + "/");
            b.append("\n• Serviciu de accesibilitate").append(installed ? (on ? " (ACTIV)" : " (oprit)") : "")
                .append(": normal pentru cititoare de ecran, manageri de parole, automatizări; risc: poate vedea tot ce e pe ecran și apăsa în locul tău.");
        }
        if (hasService(p, Manifest.permission.BIND_NOTIFICATION_LISTENER_SERVICE)) {
            n++;
            boolean on = notif != null && notif.contains(p.packageName + "/");
            b.append("\n• Acces la notificări").append(installed ? (on ? " (ACTIV)" : " (oprit)") : "")
                .append(": normal pentru ceasuri inteligente, mesagerie; risc: citește codurile și mesajele din notificări.");
        }
        if (hasReceiver(p, Manifest.permission.BIND_DEVICE_ADMIN)) {
            n++;
            boolean on = false;
            if (installed) try {
                android.app.admin.DevicePolicyManager dpm = context.getSystemService(android.app.admin.DevicePolicyManager.class);
                if (dpm != null && dpm.getActiveAdmins() != null) for (android.content.ComponentName cn : dpm.getActiveAdmins()) if (p.packageName.equals(cn.getPackageName())) on = true;
            } catch (Exception ignored) {}
            b.append("\n• Administrator dispozitiv").append(installed ? (on ? " (ACTIV)" : " (inactiv)") : "")
                .append(": normal pentru aplicații de serviciu, „găsește-mi telefonul”; risc: poate bloca telefonul și se dezinstalează greu.");
        }
        if (n == 0) return "Nu cere permisiuni sensibile.";
        return b.toString();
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

    // ------------------------------------------------------------------ 2.6.0: privacy (simple rows, trackers, unjustified permissions, Pro)

    private static TrackerDetector trackerDetector;
    private static PermissionAudit permissionAudit;

    static synchronized TrackerDetector trackerDetector(Context c) {
        if (trackerDetector == null) {
            try (InputStream in = c.getAssets().open("lists/trackers.txt")) { trackerDetector = new TrackerDetector(in); }
            catch (Exception e) { try { trackerDetector = new TrackerDetector(new ByteArrayInputStream(new byte[0])); } catch (Exception ignored) {} }
        }
        return trackerDetector;
    }

    static synchronized PermissionAudit permissionAudit(Context c) {
        if (permissionAudit == null) {
            InputStream t = null, m = null;
            try {
                t = c.getAssets().open("rules/app_types.txt");
                m = c.getAssets().open("ml/kira_perm.txt");
                permissionAudit = new PermissionAudit(t, m);
            } catch (Exception e) {
                try { permissionAudit = new PermissionAudit(null, null); } catch (Exception ignored) {}
            } finally {
                try { if (t != null) t.close(); } catch (Exception ignored) {}
                try { if (m != null) m.close(); } catch (Exception ignored) {}
            }
        }
        return permissionAudit;
    }

    /** What the app is and what it may access, Android-free, for PermissionAudit. */
    PermissionAudit.Input auditInput(PackageInfo p, boolean installed) {
        PermissionAudit.Input in = new PermissionAudit.Input();
        in.packageName = p.packageName;
        in.installed = installed;
        ApplicationInfo ai = p.applicationInfo;
        try { if (ai != null) in.label = String.valueOf(ai.loadLabel(pm)); } catch (Exception ignored) {}
        if (ai != null) in.category = ai.category;
        if (p.requestedPermissions != null) for (int i = 0; i < p.requestedPermissions.length; i++) {
            String perm = p.requestedPermissions[i];
            in.requested.add(perm);
            boolean g = p.requestedPermissionsFlags != null && i < p.requestedPermissionsFlags.length
                && (p.requestedPermissionsFlags[i] & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0;
            String op = APP_OPS.get(perm);
            if (installed && op != null && ai != null) g = appOpAllowed(op, ai.uid, p.packageName, g);
            if (g) in.granted.add(perm);
        }
        in.hasA11y = hasService(p, Manifest.permission.BIND_ACCESSIBILITY_SERVICE);
        in.hasNotif = hasService(p, Manifest.permission.BIND_NOTIFICATION_LISTENER_SERVICE);
        in.hasAdmin = hasReceiver(p, Manifest.permission.BIND_DEVICE_ADMIN);
        in.ime = hasService(p, Manifest.permission.BIND_INPUT_METHOD);
        in.vpn = hasService(p, Manifest.permission.BIND_VPN_SERVICE);
        in.wallpaper = hasService(p, Manifest.permission.BIND_WALLPAPER);
        if (installed) {
            try {
                String a11y = android.provider.Settings.Secure.getString(context.getContentResolver(), "enabled_accessibility_services");
                String notif = android.provider.Settings.Secure.getString(context.getContentResolver(), "enabled_notification_listeners");
                in.a11yOn = a11y != null && a11y.contains(p.packageName + "/");
                in.notifOn = notif != null && notif.contains(p.packageName + "/");
            } catch (Exception ignored) {}
            try {
                android.app.admin.DevicePolicyManager dpm = context.getSystemService(android.app.admin.DevicePolicyManager.class);
                if (dpm != null && dpm.getActiveAdmins() != null) for (android.content.ComponentName cn : dpm.getActiveAdmins()) if (p.packageName.equals(cn.getPackageName())) in.adminOn = true;
            } catch (Exception ignored) {}
            try { in.defaultSms = p.packageName.equals(Telephony.Sms.getDefaultSmsPackage(context)); } catch (Exception ignored) {}
        }
        return in;
    }

    /** Permissions that Android grants in Settings ("special access"), not by the usual dialog: their real state is an app-op. */
    private static final java.util.Map<String, String> APP_OPS = new java.util.HashMap<String, String>();
    static {
        APP_OPS.put(Manifest.permission.SYSTEM_ALERT_WINDOW, "android:system_alert_window");
        APP_OPS.put(Manifest.permission.REQUEST_INSTALL_PACKAGES, "android:request_install_packages");
        APP_OPS.put(Manifest.permission.WRITE_SETTINGS, "android:write_settings");
        APP_OPS.put("android.permission.PACKAGE_USAGE_STATS", "android:get_usage_stats");
        APP_OPS.put("android.permission.MANAGE_EXTERNAL_STORAGE", "android:manage_external_storage");
    }

    @SuppressWarnings("deprecation")
    private boolean appOpAllowed(String op, int uid, String pkg, boolean fallback) {
        try {
            android.app.AppOpsManager ops = context.getSystemService(android.app.AppOpsManager.class);
            if (ops == null) return fallback;
            int mode = Build.VERSION.SDK_INT >= 29 ? ops.unsafeCheckOpNoThrow(op, uid, pkg) : ops.checkOpNoThrow(op, uid, pkg);
            if (mode == android.app.AppOpsManager.MODE_ALLOWED) return true;
            if (mode == android.app.AppOpsManager.MODE_DEFAULT) return fallback;
            return false;
        } catch (Exception e) { return fallback; }
    }

    /** Trackers in the app's code; cached per app version (reading the code of a big app takes a few seconds). */
    TrackerDetector.Result trackers(PackageInfo p, String apkPath, boolean installed) {
        TrackerDetector td = trackerDetector(context);
        String key = installed ? "trk1:" + p.packageName + "@" + p.lastUpdateTime + "/" + td.size() : null;
        String cached = key == null ? null : cache.get(key);
        if (cached != null) {
            TrackerDetector.Result r = new TrackerDetector.Result();
            String[] parts = cached.split("\\|", -1);
            r.limited = "1".equals(parts[0]);
            if (parts.length > 2) { try { r.dexFiles = Integer.parseInt(parts[1]); r.classes = Integer.parseInt(parts[2]); } catch (Exception ignored) {} }
            for (int i = 3; i < parts.length; i++) {
                String[] ne = parts[i].split("=", 2);
                for (TrackerDetector.Tracker t : td.all()) if (t.name.equals(ne[0])) { r.found.add(t); r.evidence.put(t.name, ne.length > 1 ? ne[1] : ""); }
            }
            return r;
        }
        if (apkPath == null) return null;
        TrackerDetector.Result r = td.scanApk(new File(apkPath));
        if (key != null && !cancelled) {
            StringBuilder b = new StringBuilder();
            b.append(r.limited ? "1" : "0").append('|').append(r.dexFiles).append('|').append(r.classes);
            for (TrackerDetector.Tracker t : r.found) b.append('|').append(t.name).append('=').append(r.evidence.get(t.name));
            cache.put(key, b.toString());
            cache.flush();
        }
        return r;
    }

    private void addPrivacy(PackageInfo p, String apkPath, boolean installed, Verdict v, boolean heuristicPath) {
        PermissionAudit pa = permissionAudit(context);
        PermissionAudit.Input in = auditInput(p, installed);
        PermissionAudit.Report rep = pa.audit(in);
        TrackerDetector.Result tr = withTrackers ? trackers(p, apkPath, installed) : null;
        v.items.clear(); v.notes.clear(); v.trackers.clear();
        for (PermissionAudit.Row r : rep.rows) {
            boolean on = r.granted || r.active;
            int tone = r.unusual != null ? 2 : on && r.perm.sensitivity >= 3 ? 1 : 0;
            v.items.add(new Verdict.Item(r.perm.icon, r.perm.name, (r.unusual != null ? "⚠ " : "") + r.state, r.explanation(), tone, on));
        }
        for (PermissionAudit.Line l : PermissionAudit.privacyLines(rep, tr)) v.notes.add(new Verdict.Item(l.icon, l.text, "", l.detail, l.tone, false));
        if (tr != null) for (TrackerDetector.Tracker t : tr.found) v.trackers.add(t.name + "|" + t.category);
        v.appType = rep.type == null ? null : rep.type.name;
        // 2.6.2: "0/100" is the SECURITY risk; an app full of ad trackers must not read as simply "în regulă"
        if (v.level == Verdict.Level.CLEAN && v.headline == null) {
            int g = PermissionAudit.privacyGrade(rep, tr);
            if (g == 2) v.headline = "Fără malware, dar te urmărește mult";
            else if (g == 1 && tr != null && !tr.found.isEmpty()) v.headline = "Fără malware; are câțiva urmăritori";
        }

        // security verdict: unjustified permissions count only as "Atenție", only outside official stores, never as malware alone
        if (heuristicPath && !rep.unusual.isEmpty()) {
            String groups = PermissionAudit.names(rep.unusualGroups(), 4);
            if (rep.level >= 2)
                v.add(Verdict.Level.INFO, 20, "Permisiuni nejustificate: e " + rep.type.name + ", dar cere " + groups
                    + ". Nu dovedește că e malware, dar întreabă-te de ce ar avea nevoie de ele.");
            else if (rep.model >= pa.high)
                v.add(Verdict.Level.INFO, 10, "Cere " + groups + ", neobișnuit pentru " + rep.type.name
                    + ", iar modelul AI găsește setul de permisiuni asemănător cu al aplicațiilor malware.");
        }
        v.pro = proSections(p, installed, in, rep, tr, pa, v);
    }

    private String proSections(PackageInfo p, boolean installed, PermissionAudit.Input in, PermissionAudit.Report rep,
                               TrackerDetector.Result tr, PermissionAudit pa, Verdict v) {
        StringBuilder b = new StringBuilder();
        ApplicationInfo ai = p.applicationInfo;
        java.text.SimpleDateFormat df = new java.text.SimpleDateFormat("dd.MM.yyyy HH:mm", Locale.ROOT);
        b.append("## Identitate\n");
        b.append("Pachet: ").append(p.packageName).append('\n');
        long code = Build.VERSION.SDK_INT >= 28 ? p.getLongVersionCode() : p.versionCode;
        b.append("Versiune: ").append(p.versionName).append(" (cod ").append(code).append(")\n");
        if (installed) {
            String inst = installerOf(p.packageName);
            String instName = inst;
            try { if (inst != null) instName = pm.getApplicationLabel(pm.getApplicationInfo(inst, 0)) + " (" + inst + ")"; } catch (Exception ignored) {}
            b.append("Instalată din: ").append(inst == null ? "necunoscut (fișier APK / ADB)" : instName)
                .append(STORES.contains(inst == null ? "" : inst) ? " — magazin oficial" : "").append('\n');
            if (p.firstInstallTime > 0) b.append("Prima instalare: ").append(df.format(new java.util.Date(p.firstInstallTime))).append('\n');
            if (p.lastUpdateTime > 0) b.append("Ultima actualizare: ").append(df.format(new java.util.Date(p.lastUpdateTime))).append('\n');
        }
        if (ai != null) {
            b.append("Construită pentru Android API ").append(ai.targetSdkVersion);
            if (Build.VERSION.SDK_INT >= 24) b.append(" (minim ").append(ai.minSdkVersion).append(")");
            b.append('\n');
            if (ai.sourceDir != null) { File f = new File(ai.sourceDir); if (f.isFile()) b.append("Mărime APK: ").append(f.length() / 1024 / 1024).append(" MB\n"); }
        }
        if (v.sha256 != null) b.append("SHA-256 APK: ").append(v.sha256).append('\n');
        for (String c : certHashes(p)) b.append("Certificat SHA-256: ").append(c).append('\n');
        try {
            for (Signature s : signatures(p)) {
                X509Certificate c = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(s.toByteArray()));
                String dn = c.getSubjectX500Principal().getName();
                b.append("Semnat de: ").append(dn).append('\n');
                if (dn.contains("O=Google Inc.") && dn.contains("CN=Android"))
                    b.append("   (nume tipic pentru cheile create de Google Play pentru dezvoltatori, „Play App Signing”; numele se poate copia, ")
                        .append("deci contează amprenta de mai sus și magazinul din care e instalată)\n");
                break;
            }
        } catch (Exception ignored) {}

        b.append("\n## Permisiuni (").append(in.requested.size()).append(" cerute)\n");
        b.append("Tipul aplicației: ").append(rep.type == null ? "necunoscut (nu pot spune ce e neobișnuit)"
            : rep.type.name + " (după " + rep.typeSource + ")").append('\n');
        // 2.6.2: grouped (sensitive / advertising / normal), granted first, every permission in plain words
        final String pkgName = p.packageName;
        final Set<String> grantedSet = in.granted;
        List<String> sorted = new ArrayList<String>(in.requested);
        Collections.sort(sorted, new Comparator<String>() {
            @Override public int compare(String x, String y) {
                int rx = PermissionAudit.listRank(x, pkgName), ry = PermissionAudit.listRank(y, pkgName);
                if (rx != ry) return rx - ry;
                int gx = grantedSet.contains(x) ? 0 : 1, gy = grantedSet.contains(y) ? 0 : 1;
                if (gx != gy) return gx - gy;
                PermissionAudit.Perm px = PermissionAudit.perm(x), py = PermissionAudit.perm(y);
                if (px != null && py != null && px.sensitivity != py.sensitivity) return py.sensitivity - px.sensitivity;
                return x.compareTo(y);
            }
        });
        int lastRank = -1;
        String[] heads = {"Sensibile (acces la date personale):", "Pentru reclame:", "Normale (date automat la instalare, fără acces la date personale):", "Altele:"};
        for (String perm : sorted) {
            int rank = PermissionAudit.listRank(perm, pkgName);
            if (rank != lastRank) { b.append(heads[rank]).append('\n'); lastRank = rank; }
            PermissionAudit.Perm cp = PermissionAudit.perm(perm);
            String flag = "";
            if (cp != null && rep.type != null && !rep.type.expects(cp.group) && cp.sensitivity >= 2) flag = "  ⚠ neobișnuită pentru tip";
            else if (cp != null && cp.sensitivity >= 3) flag = "  (sensibilă)";
            String plain = PermissionAudit.plainName(perm, pkgName);
            b.append(in.installed ? (in.granted.contains(perm) ? "✓ " : "– ") : "• ")
                .append(plain != null ? plain + " — " : "").append(PermissionAudit.shortName(perm)).append(flag).append('\n');
        }
        if (in.hasA11y) b.append(in.a11yOn ? "✓ " : "– ").append("Serviciu de accesibilitate\n");
        if (in.hasNotif) b.append(in.notifOn ? "✓ " : "– ").append("Acces la notificări\n");
        if (in.hasAdmin) b.append(in.adminOn ? "✓ " : "– ").append("Administrator dispozitiv\n");
        b.append("(✓ = permisă acum, – = cerută dar nepermisă)\n");

        b.append("\n## Urmăritori în cod (reclame, analiză)\n");
        if (tr == null) b.append("Nu s-a verificat în scanarea completă. Deschide aplicația din „Analizează o aplicație anume” sau apasă Raport Pro.\n");
        else {
            if (tr.found.isEmpty()) b.append("Nu am găsit niciunul din cei ").append(trackerDetector(context).size()).append(" urmăritori cunoscuți de Kira.\n");
            for (TrackerDetector.Tracker t : tr.found)
                b.append("• ").append(t.name).append(" — ").append(t.category).append(": ").append(TrackerDetector.explain(t.category))
                    .append("\n   găsit în cod: ").append(tr.evidence.get(t.name)).append('\n');
            b.append("Cod citit: ").append(tr.dexFiles).append(" fișiere dex, ").append(tr.classes).append(" clase")
                .append(tr.limited ? " (o parte nu s-a putut citi)" : "").append(".\n");
            b.append("Urmăritorii din cod arată cu cine e construită aplicația să vorbească; nu toți sunt folosiți de fiecare dată.\n");
        }

        b.append("\n## Model AI (permisiuni)\n").append(pa.modelText(rep)).append('\n');
        return b.toString();
    }
}
