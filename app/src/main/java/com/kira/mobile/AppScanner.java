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
            contentScan(java.util.Collections.singletonList(apk), v, null, null);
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
        v.preinstalled = installed && p.applicationInfo != null && (p.applicationInfo.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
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
            v.trusted = true;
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
        String known = null;          // name of the malware when a signature matches (also used to recognise its relatives)
        List<String> allCerts = new ArrayList<String>(certs);
        allCerts.addAll(certSha1(p));  // 2.8.0: the Echap list identifies certificates by SHA-1
        for (String cert : allCerts) {
            String c = db.findCert(cert);
            if (c == null || known != null) continue;
            String src = db.certSource(cert);
            if (KiraDatabase.spySource(src)) { if (spyApp(v, c, src, true, trustedSource)) known = c; }
            else { v.add(Verdict.Level.MALWARE, 90, "Semnat cu un certificat folosit de malware: " + c); v.confirmed = true; known = c; }
            v.src(KiraDatabase.sourceName(src));
        }
        String hit = db.findPackage(p.packageName);
        if (hit != null) {
            String src = db.packageSource(p.packageName);
            if (KiraDatabase.spySource(src)) { if (v.category == null) spyApp(v, hit, src, false, trustedSource); }
            else { v.add(Verdict.Level.MALWARE, 90, "Numele pachetului apare în baza de malware: " + hit); v.confirmed = true; if (known == null) known = hit; }
            v.src(KiraDatabase.sourceName(src));
        }
        boolean debugSigned = !trustedSource && isDebugCert(p);
        String cacheKey = ENGINE + ":" + p.packageName + "@" + p.lastUpdateTime;
        String ruleVersion = rules.version() + "/" + yara.size();
        String cached = installed ? cache.get(cacheKey) : null;
        String sha = null; Set<String> ruleIds = new HashSet<String>(); boolean nestedApk = false;
        java.util.Map<String, String> evidence = new java.util.HashMap<String, String>();   // rule → „word” în file
        boolean[] minerFiles = new boolean[2];   // [0] XMRig/miner executable file inside, [1] miner library inside
        if (cached != null && cached.startsWith(ruleVersion + "|")) {
            String[] parts = cached.split("\\|", -1);
            sha = parts[1].isEmpty() ? null : parts[1];
            for (String id : parts[2].split(",")) if (!id.isEmpty()) ruleIds.add(id);
            nestedApk = "1".equals(parts[3]);
            v.limited = "1".equals(parts[4]);
            if (parts.length > 5) { minerFiles[0] = parts[5].contains("e"); minerFiles[1] = parts[5].contains("l"); }
            for (int i = 6; i < parts.length; i++) { int eq = parts[i].indexOf('='); if (eq > 0) evidence.put(parts[i].substring(0, eq), parts[i].substring(eq + 1)); }
        } else if (apkPath != null) {
            File f = new File(apkPath);
            if (f.length() <= MAX_HASH_BYTES) {
                try (InputStream in = new FileInputStream(f)) { sha = cancelled ? null : Hashing.sha256(in, null, null, null); }
                catch (Exception e) { v.limited = true; }
            } else v.limited = true;
            // Store apps: signatures only (the store already reviews them). Preinstalled: only the serious rules (below).
            if (!fromStore) {
                boolean[] nested = new boolean[3];
                ruleIds = contentScan(apkFiles(p, apkPath, installed), v, nested, evidence);
                nestedApk = nested[0]; minerFiles[0] = nested[1]; minerFiles[1] = nested[2];
            }
            if (installed && !cancelled) {
                StringBuilder ids = new StringBuilder();
                for (String id : ruleIds) ids.append(id).append(',');
                StringBuilder ev = new StringBuilder();
                for (java.util.Map.Entry<String, String> e : evidence.entrySet()) ev.append('|').append(e.getKey()).append('=').append(e.getValue().replaceAll("[\\p{Cntrl}|]", " "));
                cache.put(cacheKey, ruleVersion + "|" + (sha == null ? "" : sha) + "|" + ids + "|"
                    + (nestedApk ? "1" : "0") + "|" + (v.limited ? "1" : "0") + "|" + (minerFiles[0] ? "e" : "") + (minerFiles[1] ? "l" : "") + ev);
            }
        }
        v.sha256 = sha;
        if (sha != null) {
            String h = db.findHash(sha);
            if (h != null) { if (KiraDatabase.spySource(db.hashSource(sha))) { v.stalkerware = true; v.category = SPY; } known = h; v.add(Verdict.Level.MALWARE, 100, "Fișierul aplicației este identic cu un malware cunoscut: " + h); v.confirmed = true; v.src(KiraDatabase.sourceName(db.hashSource(sha))); }
            SystemDefense.Ioc ioc = SystemDefense.get(context).hash(sha);   // 2.7.0: GhostBroker & co. (public indicators)
            if (ioc != null && h == null) { v.add(Verdict.Level.MALWARE, 100, "Fișierul aplicației este identic cu un malware cunoscut: " + ioc.text()); v.confirmed = true; known = ioc.family; v.src(ioc.source); }
        }
        if (known != null && v.confirmed && apkPath != null && !cancelled) learnPrint(apkPath, known);

        // ---- 2. content rules
        PermissionAudit.Input shape = auditInput(p, installed);
        boolean hasLauncherIcon = !installed || hasLauncher(p, true);
        if (!ruleIds.isEmpty()) v.src(Verdict.SRC_RULES);
        PackerDetector.Result pack = trustedSource ? null : packing(p, apkPath, installed);
        AppRules.Facts rf = new AppRules.Facts();
        rf.preinstalled = preinstalled; rf.hidden = !hasLauncherIcon; rf.declaredMiner = declaresMining(p, v.target);
        rf.accessibility = shape.hasA11y; rf.notifications = shape.hasNotif;
        for (String x : shape.requested) {
            rf.sms |= x.endsWith("_SMS"); rf.contacts |= x.endsWith(".READ_CONTACTS"); rf.calls |= x.endsWith("_CALL_LOG"); rf.mic |= x.endsWith(".RECORD_AUDIO");
            rf.camera |= x.endsWith("permission.CAMERA"); rf.location |= x.endsWith("_LOCATION"); rf.storage |= x.endsWith("_EXTERNAL_STORAGE") || x.contains(".READ_MEDIA_");
        }
        rf.minerFile = minerFiles[0]; rf.minerLibrary = minerFiles[1];
        rf.hiddenCode = pack != null && (pack.payload != null || pack.codeHidden());
        List<AppRules.Hit> hits = new ArrayList<AppRules.Hit>();
        for (ContentRules.Rule r : ruleObjects(ruleIds)) hits.add(new AppRules.Hit(r.id, r.severity, r.description, evidence.get(r.id), false));
        for (YaraLite.Rule y : yaraObjects(ruleIds)) {
            hits.add(new AppRules.Hit(y.name, y.severity, y.description + ("info".equals(y.severity) ? "" : " (regula YARA " + y.name + ")"), "", true));
            v.src(ContentAnalyzer.SRC_YARA);
        }
        AppRules.Result code = AppRules.judge(hits, rf);
        for (AppRules.Line l : code.lines) v.add(l.level, l.points, l.text);
        if (code.category != null) v.category = code.category;

        // ---- 3. behaviour heuristics: only for apps from outside official stores
        if (trustedSource) {
            if (installed && fromStore) versionChanges(p, v, ruleIds, false, true);
            v.capabilities = (fromStore ? "Instalată dintr-un magazin oficial: verificată după semnături (hash, certificat, pachet)."
                : "Aplicație preinstalată de producător: verificată după semnături și reguli grave (mineri, interceptare SMS, root, exfiltrare).")
                + (code.notes.isEmpty() ? "" : "\n\nDe știut: " + join(code.notes))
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

        // ---- 2.8.0: impostor, hidden code, relatives of known malware, changes between versions, installation chain
        KnownApps.Result who = knownApps(context).check(p.packageName, v.target, certs);
        if (who.kind == KnownApps.Kind.UNVERIFIED && !installed && installedFromStoreWithOtherKey(p, certs))
            who = new KnownApps.Result(KnownApps.Kind.RESIGNED, who.app, p.packageName);
        if (who.kind == KnownApps.Kind.GENUINE) code.genuine();
        if (who.impostor()) {
            v.add(Verdict.Level.SUSPICIOUS, who.points(), who.text());
            v.category = "Aplicație impostoare (se dă drept " + who.app.name() + ")";
            v.headline = "Se dă drept " + who.app.name() + ", dar nu este";
            v.src(SRC_IMPOSTOR);
        } else if (who.points() > 0) v.add(Verdict.Level.INFO, who.points(), who.text());
        else if (who.kind == KnownApps.Kind.GENUINE)
            v.add(Verdict.Level.CLEAN, 0, "Semnătura este cea publicată de producător (" + who.app.site + "): este aplicația adevărată, nu o imitație.");
        else if (!installed && otherKeyThanInstalled(p, certs))
            v.add(Verdict.Level.INFO, 20, "Are același nume tehnic ca aplicația deja instalată, dar e semnată de altcineva. Nu e o actualizare a ei: ia actualizările doar din locul de unde ai instalat aplicația.");

        pack = PackerDetector.unlessGenuine(pack, who.kind);
        boolean codeHidden = pack != null && (pack.codeHidden() || pack.tampered != null || pack.disguised != null);
        if (pack != null) for (PackerDetector.Line l : PackerDetector.lines(pack, accessibility || smsRead || notifListener || deviceAdmin || installs, overlay))
            v.add(l.suspicious ? Verdict.Level.SUSPICIOUS : Verdict.Level.INFO, l.points, l.text);

        if (known == null) {
            CodePrint.Match m = relative(p, apkPath, installed);
            if (m != null) {
                if (m.family()) { v.add(Verdict.Level.SUSPICIOUS, 70, "Rudă cu un virus cunoscut: " + m.percent() + "% din cod este la fel ca la " + m.name + ". Probabil e o versiune nouă a lui."); v.category = "Asemănătoare cu " + m.name; }
                else v.add(Verdict.Level.INFO, 25, "Are cod în comun (" + m.percent() + "%) cu un virus cunoscut: " + m.name + ". Poate fi o coincidență: verifică de unde ai aplicația.");
                v.src(SRC_RELATIVE);
            }
        }
        if (installed) {
            versionChanges(p, v, ruleIds, codeHidden, false);
            InstallChain.Result chain = InstallChain.judge(AppWatch.facts(context, p, auditInput(p, true), installerOf(p.packageName), hidden, codeHidden, who.impostor()));
            if (chain.suspicious()) v.add(Verdict.Level.SUSPICIOUS, 50, chain.text());
            else if (chain.notable()) v.add(Verdict.Level.INFO, 15, chain.text());
        }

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
        boolean codeSign = code.codeSign() || ruleIds.contains("TELEGRAM_C2") || ruleIds.contains("SMS_INTERCEPT");
        boolean extra = hidden || deviceAdmin || installs || notifListener || codeSign;
        PermissionAudit.Report guess = permissionAudit(context).audit(shape);
        String typeByName = guess.type != null && "nume".equals(guess.typeSource) ? guess.type.id : null;
        // an automation or screen reader app lives from exactly these rights; it stays "Atenție" unless it hides or its code intercepts messages
        boolean helper = "automation".equals(typeByName) && !hidden && !ruleIds.contains("TELEGRAM_C2") && !ruleIds.contains("SMS_INTERCEPT") && !who.impostor();
        if (accessibility && (overlay || smsRead)) {
            String combo = "Combinația Accesibilitate + " + (overlay ? "ferestre suprapuse" : "citire SMS");
            if (sideloaded && extra && !helper)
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
        } else if (smsRead && !defaultSms && ruleIds.contains("TELEGRAM_C2") && sideloaded) {
            v.add(Verdict.Level.SUSPICIOUS, 40, "Citește SMS-uri și are cod care trimite date către un bot Telegram (tipic pentru furtul de coduri).");
        }
        if ((accessibility || notifListener) && location && (mic || camera) && hidden)
            v.add(Verdict.Level.SUSPICIOUS, 45 + 10 * pts, "Profil de aplicație spion (stalkerware): ascunsă, cu acces la ecran/notificări, locație și " + (mic ? "microfon" : "cameră") + ".");
        if (installs && hidden && sideloaded)
            v.add(Verdict.Level.SUSPICIOUS, 30, "Aplicație ascunsă care poate instala alte aplicații (dropper).");
        String costume = SideloadRisk.costume(v.target);
        if (deviceAdmin && sideloaded && (hidden || overlay && (costume != null || ruleIds.contains("DEVICE_LOCKER") && guess.type == null)))
            v.add(Verdict.Level.SUSPICIOUS, 35, "Cere drepturi de administrator și " + (hidden ? "nu are iconiță în meniu" : "poate acoperi ecranul") + " (tipic ransomware care blochează telefonul).");
        else if (deviceAdmin && sideloaded && costume != null && ruleIds.contains("DEVICE_LOCKER"))
            v.add(Verdict.Level.SUSPICIOUS, 40, "Pare " + costume + ", dar cere drepturi de administrator și are cod care blochează telefonul sau îi schimbă parola. O astfel de aplicație nu are nevoie de asta (tipic ransomware).");
        else if (deviceAdmin && sideloaded && ruleIds.contains("DEVICE_LOCKER"))
            v.add(Verdict.Level.INFO, 20, "Cere drepturi de administrator și poate bloca telefonul sau schimba parola lui. Au nevoie de asta aplicațiile care îți găsesc telefonul; altfel, nu îi da aceste drepturi.");
        else if (deviceAdmin && sideloaded && overlay)
            v.add(Verdict.Level.INFO, 20, "Cere drepturi de administrator și poate desena peste alte aplicații. Au nevoie de ele aplicațiile care găsesc sau blochează telefonul la cererea ta; altfel, nu îi da aceste drepturi.");
        if (sideloaded) {
            SideloadRisk.Facts f = new SideloadRisk.Facts();
            f.label = v.target; f.type = typeByName;
            f.internet = perms.contains(Manifest.permission.INTERNET);
            f.smsRead = smsRead; f.smsSend = smsSend; f.overlay = overlay; f.installs = installs; f.location = location; f.mic = mic; f.camera = camera;
            f.contacts = perms.contains(Manifest.permission.READ_CONTACTS); f.calls = calls;
            f.accessibility = accessibility; f.notifications = notifListener; f.admin = deviceAdmin; f.keyboard = shape.ime;
            f.redirectCalls = perms.contains(Manifest.permission.PROCESS_OUTGOING_CALLS);
            f.cardEmulation = hasService(p, "android.permission.BIND_NFC_SERVICE");
            f.smsApp = defaultSms || hasReceiver(p, "android.permission.BROADCAST_SMS") && (hasReceiver(p, "android.permission.BROADCAST_WAP_PUSH") || !f.internet);
            f.hidden = hidden; f.nestedApk = nestedApk; f.encryptedPayload = pack != null && pack.payload != null;
            f.genuine = who.kind == KnownApps.Kind.GENUINE;
            f.vpn = shape.vpn; f.tonProxy = ruleIds.contains("TUNNEL_TON"); f.tunnel = ruleIds.contains("TUNNEL_SOCKS");
            for (SideloadRisk.Finding x : SideloadRisk.judge(f)) v.add(x.suspicious ? Verdict.Level.SUSPICIOUS : Verdict.Level.INFO, x.points, x.text);
        }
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
        if (nestedApk && sideloaded && !installs)
            v.add(Verdict.Level.INFO, 10, "Conține o altă aplicație (APK) ascunsă în interior.");
        if (!code.info.isEmpty()) {
            // 3.0.0: two different kinds of risky code AND access worth stealing; many honest apps have one of them
            boolean reach = accessibility || smsRead || notifListener || deviceAdmin || hidden || installs && (rf.hiddenCode || nestedApk || costume != null);      // app stores and browsers install apps too
            if (sideloaded && !helper && reach && !code.risky.isEmpty() && code.topics.size() >= 2)
                v.add(Verdict.Level.SUSPICIOUS, 15 + 5 * code.info.size(), "Cod cu mai multe comportamente riscante: " + join(code.info));
            else for (String t : code.info) v.add(Verdict.Level.INFO, 3, t);
        }
        if (debugSigned) caps.add("semnată cu cheie de dezvoltare (normal pentru aplicațiile compilate de tine)");
        if (!caps.isEmpty()) v.capabilities = "Acces sensibil: " + join(caps) + ". Sursă: " + src + ".";
        else v.capabilities = "Sursă: " + src + ".";
        if (who.kind == KnownApps.Kind.GENUINE && !code.notes.isEmpty()) v.capabilities += "\n\nDe știut: " + join(code.notes);
        v.capabilities += "\n\n" + permissionReport(p, installed);
        finish(v);
        if (v.level != Verdict.Level.CLEAN && v.level != Verdict.Level.ERROR && v.isThreat() && !v.sources.contains(Verdict.SRC_RULES)) v.src(Verdict.SRC_HEURISTIC);
        else if (v.level == Verdict.Level.INFO && v.sources.isEmpty()) v.src(Verdict.SRC_HEURISTIC);
        return v;
    }

    static final String SRC_IMPOSTOR = "Lista Kira de aplicații reale (semnături publicate de producători)", SRC_RELATIVE = "Asemănarea codului (Kira)";
    private static final String SPY = "Aplicație de spionaj (stalkerware)";

    // ------------------------------------------------------------------ 2.8.0

    private static KnownApps knownApps;
    private static CodePrint.Book prints;

    /** Forgets the lists read from files: called when a Knowledge Pack changes them. */
    static synchronized void reloadLists() { knownApps = null; prints = null; }

    static synchronized KnownApps knownApps(Context c) {
        if (knownApps == null) {
            File pack = KnowledgePacks.activeFile(c, "lists/known_apps.txt");
            try (InputStream in = c.getAssets().open("lists/known_apps.txt"); InputStream extra = pack == null ? null : new FileInputStream(pack)) { knownApps = new KnownApps(in, extra); }
            catch (Exception e) { try { knownApps = new KnownApps(); } catch (java.io.IOException ignored) {} }
        }
        return knownApps;
    }

    private static File printsFile(Context c) { return new File(c.getFilesDir(), "code_prints.txt"); }

    private static synchronized CodePrint.Book prints(Context c) {
        if (prints == null) {
            CodePrint.Book b = new CodePrint.Book();
            for (File f : new File[]{KnowledgePacks.activeFile(c, "lists/code_prints.txt"), printsFile(c)})
                if (f != null && f.isFile()) try (InputStream in = new FileInputStream(f)) { b.load(in); } catch (Exception ignored) {}
            prints = b;
        }
        return prints;
    }

    /** Confirmed malware met on this phone: its code print stays here (never sent), so its next versions are recognised. */
    private void learnPrint(String apkPath, String name) {
        synchronized (AppScanner.class) {
            CodePrint.Book b = prints(context);
            if (b.size() >= 2000) return;
            CodePrint p = CodePrint.of(new File(apkPath));
            CodePrint.Match m = p == null ? null : b.best(p);
            if (p == null || m != null && m.score >= 0.98) return;
            try (java.io.FileOutputStream o = new java.io.FileOutputStream(printsFile(context), true)) {
                o.write((p.hex() + "|" + name.replaceAll("[\\p{Cntrl}|]", " ") + "\n").getBytes("UTF-8"));
                prints = null;
            } catch (Exception ignored) {}
        }
    }

    private CodePrint.Match relative(PackageInfo p, String apkPath, boolean installed) {
        CodePrint.Book b = prints(context);
        if (b.size() == 0 || apkPath == null || cancelled) return null;
        String key = installed ? "cp1:" + p.packageName + "@" + p.lastUpdateTime : null, hex = key == null ? null : cache.get(key);
        CodePrint mine;
        if (hex != null) mine = CodePrint.parse(hex);
        else {
            mine = CodePrint.of(new File(apkPath));
            if (key != null) cache.put(key, mine == null ? "-" : mine.hex());
        }
        return mine == null ? null : b.best(mine);
    }

    private PackerDetector.Result packing(PackageInfo p, String apkPath, boolean installed) {
        if (apkPath == null || cancelled) return null;
        String key = installed ? "pk" + PACK_RULES + ":" + p.packageName + "@" + p.lastUpdateTime : null;
        PackerDetector.Result r = key == null ? null : PackerDetector.Result.decode(cache.get(key));
        if (r != null) return r;
        List<File> apks = apkFiles(p, apkPath, installed);
        Set<String> comps = new HashSet<String>();
        if (p.activities != null) for (ActivityInfo a : p.activities) comps.add(a.targetActivity != null ? a.targetActivity : a.name);
        if (p.receivers != null) for (ActivityInfo a : p.receivers) comps.add(a.name);
        if (p.services != null) for (ServiceInfo s : p.services) comps.add(s.name);
        // a bundle installed only in part (.apks / .xapk piece) really lacks some classes: do not judge the missing ones
        if (!installed && isSplitPiece(p)) comps.clear();
        r = PackerDetector.scan(apks, comps);
        if (key != null && !cancelled) cache.put(key, r.encode());
        return r;
    }

    private static boolean isSplitPiece(PackageInfo p) {
        return p.splitNames != null && p.splitNames.length > 0
            || p.applicationInfo != null && p.applicationInfo.metaData != null && p.applicationInfo.metaData.containsKey("com.android.vending.splits.required");
    }

    /** Compares with the previous version of the app. Store apps: only a note, never a warning by itself. */
    private void versionChanges(PackageInfo p, Verdict v, Set<String> ruleIds, boolean packed, boolean store) {
        AppHistory.Snapshot s = new AppHistory.Snapshot();
        s.code = Build.VERSION.SDK_INT >= 28 ? p.getLongVersionCode() : p.versionCode;
        s.time = p.lastUpdateTime; s.name = p.versionName;
        List<String> c = certHashes(p);
        s.cert = c.isEmpty() ? "" : c.get(0);
        s.store = store; s.packed = packed;
        s.a11y = hasService(p, Manifest.permission.BIND_ACCESSIBILITY_SERVICE);
        s.notif = hasService(p, Manifest.permission.BIND_NOTIFICATION_LISTENER_SERVICE);
        s.admin = hasReceiver(p, Manifest.permission.BIND_DEVICE_ADMIN);
        s.hidden = !hasLauncher(p, true);
        if (p.requestedPermissions != null) for (String x : p.requestedPermissions) if (AppHistory.watched(x)) s.perms.add(x);
        s.rules.addAll(ruleIds);
        AppHistory.Snapshot old = AppWatch.remember(context, p.packageName, s);
        AppHistory.Diff d = AppHistory.compare(old, s);
        if (d.changes.isEmpty()) return;
        String text = d.text(old);
        if (store) v.changes = text;
        else if (d.points >= 45) v.add(Verdict.Level.SUSPICIOUS, 40, text + " Unii viruși vin curați și devin periculoși printr-o actualizare: verifică dacă funcția nouă are sens.");
        else if (d.points >= 15) v.add(Verdict.Level.INFO, 15, text);
        else v.changes = text;
    }

    private boolean otherKeyThanInstalled(PackageInfo p, List<String> certs) {
        PackageInfo mine = installed(p.packageName);
        return mine != null && !certs.isEmpty() && Collections.disjoint(certHashes(mine), certs);
    }

    /** The real app is on the phone, from an official store, and this file is signed by somebody else. */
    private boolean installedFromStoreWithOtherKey(PackageInfo p, List<String> certs) { return otherKeyThanInstalled(p, certs) && !isSideloaded(p.packageName); }

    /** Installed by the user from outside the official stores (not part of the phone). */
    boolean outsideStores(PackageInfo p) {
        boolean system = p.applicationInfo != null && (p.applicationInfo.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
        return !system && isSideloaded(p.packageName) && !isOemPreinstall(p, certHashes(p));
    }

    /**
     * App from the Echap list. A certificate is strong evidence; a package name alone can be a coincidence. Tools that many people
     * install knowingly (anti-theft, GPS trackers) are only mentioned. @return true when it is confirmed stalkerware
     */
    private static boolean spyApp(Verdict v, String name, String source, boolean byCert, boolean trustedSource) {
        if (KiraDatabase.SPY_DUAL.equals(source)) {
            v.add(Verdict.Level.INFO, 20, "Aplicație de urmărire sau control de la distanță (" + name + "). E legitimă dacă ai instalat-o chiar tu; dacă nu știi de ea, cineva o poate folosi ca să te urmărească.");
            v.category = "Aplicație de urmărire (poate fi legitimă)";
            return false;
        }
        String care = " Dacă bănuiești că cineva apropiat te urmărește, gândește-te întâi la siguranța ta: acea persoană poate afla când o dezinstalezi. Ajutor: stopstalkerware.org.";
        if (byCert && !trustedSource) {
            v.add(Verdict.Level.MALWARE, 90, "Aplicație de spionaj (stalkerware): " + name + ". Trimite pe ascuns altcuiva mesajele, locația sau apelurile tale." + care);
            v.confirmed = true; v.stalkerware = true; v.category = SPY;
            return true;
        }
        if (byCert || !trustedSource) {
            v.add(Verdict.Level.SUSPICIOUS, 60, (byCert ? "Făcută de producătorul aplicației de spionaj " : "Are același nume tehnic ca aplicația de spionaj ") + name + "." + care);
            v.stalkerware = true; v.category = SPY;
        } else v.add(Verdict.Level.INFO, 20, "Are același nume tehnic ca o aplicație de urmărire cunoscută (" + name + "). Dacă nu ai instalat-o tu, verifică cine a făcut-o.");
        return false;
    }

    private static List<String> certSha1(PackageInfo p) {
        List<String> out = new ArrayList<String>();
        try {
            for (Signature s : signatures(p)) if (s != null) out.add(Hashing.hex(java.security.MessageDigest.getInstance("SHA-1").digest(s.toByteArray())));
        } catch (Exception ignored) {}
        return out;
    }

    private static final int ENGINE = 8;
    /** Raised whenever PackerDetector changes what it finds: old results kept on the phone are then not used any more (3.0.2 forgot this). */
    private static final int PACK_RULES = 2;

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
            if (!mine.isEmpty() && mine.containsAll(certs) && certs.containsAll(mine)) return true;
            KnownApps.App kira = knownApps(context).byPackage(p.packageName);      // 3.0.2: Kira from Google Play is signed by Google, the APK on GitHub by its author
            return kira != null && kira.certs.containsAll(certs);
        } catch (Exception e) { return false; }
    }

    /** Miner program names. Assembled at run time so that Kira's own code (classes.dex) does not contain them as text:
     *  otherwise Kira's APK would match its own miner rule. */
    private static final java.util.regex.Pattern MINER_FILE = java.util.regex.Pattern.compile(".*(" + join("|",
        "xm" + rt("rig"), "xm" + rt("r-stak"), "cpuminer", "minerd", "ccminer", "cgminer", "srbminer", "t-rex", "lolminer", "nbminer") + ").*");
    private static String rt(String s) { return s; }   // not a compile-time constant: javac cannot glue the pieces together
    private static String join(String sep, String... p) { StringBuilder b = new StringBuilder(); for (String x : p) { if (b.length() > 0) b.append(sep); b.append(x); } return b.toString(); }

    /** The APK and, for an installed app, its other parts (split APKs): since 3.0.0 all of them are read. */
    private static List<File> apkFiles(PackageInfo p, String apkPath, boolean installed) {
        List<File> l = new ArrayList<File>();
        if (apkPath != null) l.add(new File(apkPath));
        if (installed && p.applicationInfo != null && p.applicationInfo.splitSourceDirs != null) for (String s : p.applicationInfo.splitSourceDirs) if (s != null) l.add(new File(s));
        return l;
    }

    /** Feeds the compiled code of all the APK parts to the rule engine, Java code first: native libraries can be huge. */
    private Set<String> contentScan(List<File> apks, Verdict v, boolean[] nestedApk, java.util.Map<String, String> evidence) {
        Set<String> ids = new HashSet<String>();
        ContentRules.Matcher m = rules.newMatcher();
        YaraLite.Scanner ys = yara.newScanner();
        long fed = 0;
        long budget = MAX_CONTENT_BYTES;
        Set<File> raw = new HashSet<File>();
        for (int round = 0; round < 2; round++) for (File apk : apks) {
            if (cancelled || budget <= 0) break;
            if (raw.contains(apk)) continue;
            String part = apks.size() > 1 && apk != apks.get(0) ? apk.getName() + " › " : "";
            try (ZipFile zip = new ZipFile(apk)) {
                Enumeration<? extends ZipEntry> en = zip.entries();
                while (en.hasMoreElements() && budget > 0) {
                    ZipEntry e = en.nextElement();
                    String n = e.getName().toLowerCase(Locale.ROOT);
                    if (round == 0 && nestedApk != null) {
                        if (n.endsWith(".apk") || n.endsWith(".jar") && n.startsWith("assets/")) nestedApk[0] = true;
                        String base = n.substring(n.lastIndexOf('/') + 1);
                        if (MINER_FILE.matcher(base).matches()) {
                            if (base.endsWith(".so") || base.contains(".so.")) nestedApk[2] = true;
                            else if (base.indexOf('.') < 0 || base.matches(".*\\.(?:elf|bin|exe|arm\\w*|aarch64|x86\\w*|wasm)")) nestedApk[1] = true;   // a picture named "t-rex.png" is not a program
                        }
                    }
                    // Only compiled code: web assets inside apps (help pages, blocklists, login forms) are not evidence.
                    if (!n.endsWith(round == 0 ? ".dex" : ".so")) continue;
                    if (cancelled) break;
                    m.source(part + e.getName());
                    try (InputStream in = zip.getInputStream(e)) { long k = StreamFeeder.feed(m, ys, in, budget, cancelCheck); budget -= k; fed += k; }
                }
            } catch (Exception e) {
                // damaged on purpose or not: what can still be read is checked byte by byte, and the result says that it is not complete
                v.limited = true;
                if (cancelled || budget <= 0 || !raw.add(apk)) continue;
                m.source(apk.getName());
                try (InputStream in = new java.io.FileInputStream(apk)) { long k = StreamFeeder.feed(m, ys, in, budget, cancelCheck); budget -= k; fed += k; }
                catch (Exception ignored) {}
            }
        }
        if (budget <= 0) v.limited = true;
        for (ContentRules.Rule r : m.matches()) if (!"file".equals(r.scope)) { ids.add(r.id); if (evidence != null) evidence.put(r.id, m.evidence(r)); }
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
        PermissionAudit.Input real = auditInput(p, installed);   // 3.0.0: the switches as they are now, special access included
        StringBuilder b = new StringBuilder("Permisiuni sensibile (o permisiune singură NU înseamnă că aplicația e periculoasă):");
        int n = 0;
        Set<String> granted = real.granted, requested = real.requested;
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
            try (InputStream in = c.getAssets().open("lists/trackers.txt"); InputStream pl = c.getAssets().open("lists/data_places.txt")) { trackerDetector = new TrackerDetector(in, pl); }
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
        in.sdk = Build.VERSION.SDK_INT;
        ApplicationInfo ai = p.applicationInfo;
        try { if (ai != null) in.label = String.valueOf(ai.loadLabel(pm)); } catch (Exception ignored) {}
        if (ai != null) in.category = ai.category;
        if (p.requestedPermissions != null) for (int i = 0; i < p.requestedPermissions.length; i++) {
            String perm = p.requestedPermissions[i];
            in.requested.add(perm);
            if (perm.startsWith("android.permission.") && PermissionAudit.perm(perm) != null) try { pm.getPermissionInfo(perm, 0); }
                catch (PackageManager.NameNotFoundException e) { in.unknown.add(perm); } catch (RuntimeException ignored) {}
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
        String key = installed ? "trk3:" + p.packageName + "@" + p.lastUpdateTime + "/" + td.size() : null;
        String cached = key == null ? null : cache.get(key);
        if (cached != null) {
            TrackerDetector.Result r = new TrackerDetector.Result();
            String[] parts = cached.split("\\|", -1);
            r.limited = "1".equals(parts[0]);
            if (parts.length > 2) { try { r.dexFiles = Integer.parseInt(parts[1]); r.classes = Integer.parseInt(parts[2]); } catch (Exception ignored) {} }
            for (int i = 3; i < parts.length; i++) {
                String[] ne = parts[i].split("=", 2);
                if (ne[0].startsWith("S:") || ne[0].startsWith("A:")) {
                    TrackerDetector.Tracker t = td.byName(ne[0].substring(2));
                    if (t != null) (ne[0].charAt(0) == 'S' ? r.services : r.addresses).put(t, ne.length > 1 ? ne[1] : "");
                    continue;
                }
                for (TrackerDetector.Tracker t : td.all()) if (t.name.equals(ne[0])) { r.found.add(t); r.evidence.put(t.name, ne.length > 1 ? ne[1] : ""); }
            }
            return r;
        }
        if (apkPath == null) return null;
        TrackerDetector.Result r = td.scanApks(apkFiles(p, apkPath, installed));
        if (key != null && !cancelled) {
            StringBuilder b = new StringBuilder();
            b.append(r.limited ? "1" : "0").append('|').append(r.dexFiles).append('|').append(r.classes);
            for (TrackerDetector.Tracker t : r.found) b.append('|').append(t.name).append('=').append(r.evidence.get(t.name));
            for (java.util.Map.Entry<TrackerDetector.Tracker, String> e : r.services.entrySet()) b.append("|S:").append(e.getKey().name).append('=').append(e.getValue());
            for (java.util.Map.Entry<TrackerDetector.Tracker, String> e : r.addresses.entrySet()) b.append("|A:").append(e.getKey().name).append('=').append(e.getValue());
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
            Verdict.Item it = new Verdict.Item(r.perm.icon, r.perm.name, (r.unusual != null ? "⚠ " : "") + r.state, r.explanation(), tone, on);
            it.section = PermissionAudit.access(r.perm);
            v.items.add(it);
        }
        for (PermissionAudit.Line l : PermissionAudit.privacyLines(rep, tr)) v.notes.add(new Verdict.Item(l.icon, l.text, "", l.detail, l.tone, false));
        if (tr != null) {   // 2.8.0: which companies and countries
            DataPlaces places = places(p, installed, tr);
            String line = places.headline();
            if (line != null) v.notes.add(new Verdict.Item("🌍", line, "", places.text(), 1, false));
        }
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

    private DataPlaces places(PackageInfo p, boolean installed, TrackerDetector.Result tr) {
        List<String> seen = new ArrayList<String>();
        if (installed && p.applicationInfo != null) for (DnsLog.Entry e : DnsLog.get(context).forUid(p.applicationInfo.uid)) seen.add(e.domain);
        return DataPlaces.of(trackerDetector(context), tr, seen);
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

        if (v.changes != null) b.append("\n## Ce s-a schimbat la ultima actualizare\n").append(v.changes).append('\n');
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
            if (tr.dexFiles == 0) b.append("Nu am putut citi codul aplicației, deci nu știu dacă are urmăritori. La aplicațiile preinstalate, Android ține uneori codul în alt loc, unde Kira nu ajunge.\n");
            else if (tr.found.isEmpty()) b.append("Nu am găsit niciunul din cei ").append(trackerDetector(context).size()).append(" urmăritori cunoscuți de Kira.\n");
            for (TrackerDetector.Tracker t : tr.found)
                b.append("• ").append(t.name).append(" — ").append(t.category).append(": ").append(TrackerDetector.explain(t.category))
                    .append("\n   găsit în cod: ").append(tr.evidence.get(t.name)).append('\n');
            b.append("Cod citit: ").append(tr.dexFiles).append(" fișiere dex, ").append(tr.classes).append(" clase")
                .append(tr.limited ? " (o parte nu s-a putut citi)" : "").append(".\n");
            b.append("Urmăritorii din cod arată cu cine e construită aplicația să vorbească; nu toți sunt folosiți de fiecare dată.\n");
        }

        b.append("\n## Unde ajung datele\n");
        if (tr == null) b.append("Se află când deschizi aplicația sau raportul Pro (Kira îi citește codul).\n");
        else {
            b.append(places(p, installed, tr).text()).append('\n');
            if (installed && !Prefs.dnsPerApp(context)) b.append("Ca să vezi și adresele căutate cu adevărat, pornește „Domenii per aplicație” din Setări › Kira Pro.\n");
        }

        b.append("\n## Model AI (permisiuni)\n").append(pa.modelText(rep)).append('\n');
        return b.toString();
    }
}
