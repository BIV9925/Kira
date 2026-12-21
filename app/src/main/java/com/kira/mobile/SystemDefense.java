package com.kira.mobile;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 2.7.0: defence against firmware / system backdoors (Keenadu, Triada, BADBOX-style) and GhostBroker-style lures.
 * Pure Java (no Android): the indicator list, the device health score and the "investment app" check, so all of it
 * is covered by the offline tests. {@link SystemCheck} feeds it with what the phone shows without root.
 *
 * Kira cannot clean a system partition (no root, and it must not have it). It detects, blocks the backdoor's servers
 * in the web filter, helps disable the infected system app, and says plainly what to do next.
 */
final class SystemDefense {

    /** One indicator from assets/lists/backdoor_iocs.txt: type|value|family|source. */
    static final class Ioc {
        final String type, value, family, source;
        Ioc(String type, String value, String family, String source) { this.type = type; this.value = value; this.family = family; this.source = source; }
        String text() { return family + " (sursa: " + source + ")"; }
    }

    private final Map<String, Ioc> hashes = new HashMap<String, Ioc>();
    private final Map<String, Ioc> domains = new HashMap<String, Ioc>();
    private final Map<String, Ioc> certs = new HashMap<String, Ioc>();
    final List<Ioc> props = new ArrayList<Ioc>();
    final List<Ioc> files = new ArrayList<Ioc>();
    final List<Ioc> models = new ArrayList<Ioc>();

    SystemDefense() {}

    private static SystemDefense shared;

    /** The list shipped in the APK (assets/lists/backdoor_iocs.txt), loaded once. */
    static synchronized SystemDefense get(android.content.Context c) {
        if (shared == null) {
            try (InputStream in = c.getApplicationContext().getAssets().open("lists/backdoor_iocs.txt")) { shared = new SystemDefense(in); }
            catch (Exception e) { shared = new SystemDefense(); }
        }
        return shared;
    }

    SystemDefense(InputStream in) throws java.io.IOException {
        BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
        String line;
        while ((line = r.readLine()) != null) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            String[] p = line.split("\\|", -1);
            if (p.length < 4) continue;
            String type = p[0].trim().toLowerCase(Locale.ROOT), value = p[1].trim();
            Ioc ioc = new Ioc(type, value, p[2].trim(), p[3].trim());
            switch (type) {
                case "md5": case "sha256": hashes.put(value.toLowerCase(Locale.ROOT), ioc); break;
                case "domain": domains.put(value.toLowerCase(Locale.ROOT), ioc); break;
                case "aospcert": certs.put(value.toLowerCase(Locale.ROOT).replace(":", ""), ioc); break;
                case "prop": props.add(ioc); break;
                case "file": files.add(ioc); break;
                case "model": models.add(ioc); break;
                default: break;
            }
        }
    }

    int size() { return hashes.size() + domains.size() + certs.size() + props.size() + files.size() + models.size(); }
    int domainCount() { return domains.size(); }
    int hashCount() { return hashes.size(); }

    /** MD5 or SHA-256 of a known infected file, or null. */
    Ioc hash(String hex) { return hex == null ? null : hashes.get(hex.toLowerCase(Locale.ROOT)); }

    /** The host or one of its parent domains is a known backdoor / malware server. */
    Ioc domain(String host) {
        if (host == null) return null;
        String h = host.toLowerCase(Locale.ROOT);
        while (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        for (int guard = 0; guard < 12 && !h.isEmpty(); guard++) {
            Ioc i = domains.get(h);
            if (i != null) return i;
            int dot = h.indexOf('.');
            if (dot < 0) break;
            h = h.substring(dot + 1);
        }
        return null;
    }

    /** SHA-256 of a public AOSP test certificate (firmware signed with keys everybody has). */
    Ioc aospCert(String sha256) { return sha256 == null ? null : certs.get(sha256.toLowerCase(Locale.ROOT).replace(":", "")); }

    /** System properties set by a known backdoor: "name = value  →  family". */
    List<String> propHits(Map<String, String> sysProps) {
        List<String> out = new ArrayList<String>();
        for (Map.Entry<String, String> e : sysProps.entrySet())
            for (Ioc i : props)
                if (e.getKey().startsWith(i.value)) { out.add(e.getKey() + "  →  " + i.text()); break; }
        return out;
    }

    /** A device model named in a public report about infected firmware (only some firmware versions may be affected). */
    Ioc model(String... names) {
        for (String n : names) {
            if (n == null || n.trim().isEmpty()) continue;
            String x = n.trim().toLowerCase(Locale.ROOT);
            for (Ioc i : models) if (x.equals(i.value.toLowerCase(Locale.ROOT)) || x.contains(i.value.toLowerCase(Locale.ROOT)) && i.value.length() >= 6) return i;
        }
        return null;
    }

    /** Parses the output of the getprop command: "[name]: [value]" per line. */
    static Map<String, String> parseGetprop(String out) {
        Map<String, String> m = new HashMap<String, String>();
        if (out == null) return m;
        for (String line : out.split("\n")) {
            int a = line.indexOf('['), b = line.indexOf("]: [");
            if (a != 0 || b < 0) continue;
            int end = line.lastIndexOf(']');
            if (end <= b + 3) { m.put(line.substring(1, b), ""); continue; }
            m.put(line.substring(1, b), line.substring(b + 4, end));
        }
        return m;
    }

    // =================================================================== device health

    /** What the phone shows about itself (no root needed). Filled by {@link SystemCheck}, or by the tests. */
    static final class Device {
        Map<String, String> props = new HashMap<String, String>();
        String securityPatch = "";        // Build.VERSION.SECURITY_PATCH, e.g. 2026-12-05
        String buildTags = "";            // Build.TAGS
        List<String> suFiles = new ArrayList<String>();
        List<String> rootApps = new ArrayList<String>();
        boolean adbEnabled;
        boolean platformTestKey;          // the "android" package is signed with the public AOSP key
        int testKeySystemApps;            // system apps signed with public AOSP keys
        String model = "", device = "", product = "", brand = "";
        long now = System.currentTimeMillis();
    }

    static final class Health {
        int score = 100;
        /** Compact rows for the simple view (icon, title, state, explanation on tap). */
        final List<Verdict.Item> rows = new ArrayList<Verdict.Item>();
        /** "−25  Bootloader deblocat" lines for the health score of the home screen. */
        final List<String> minus = new ArrayList<String>();
        int patchDays = -1;
        void take(int points, String why) { score -= points; minus.add("−" + points + "  " + why); }
    }

    static Health health(Device d) {
        Health h = new Health();
        String vbs = d.props.getOrDefault("ro.boot.verifiedbootstate", "").trim().toLowerCase(Locale.ROOT);
        String locked = d.props.getOrDefault("ro.boot.flash.locked", "").trim();
        String vbmeta = d.props.getOrDefault("ro.boot.vbmeta.device_state", "").trim().toLowerCase(Locale.ROOT);

        // 1. bootloader / verified boot
        if ("red".equals(vbs)) {
            h.take(40, "Pornirea verificată a eșuat (sistem modificat)");
            h.rows.add(new Verdict.Item("⛔", "Pornire verificată", "eșuată", "Android raportează că sistemul NU a trecut verificarea la pornire (stare roșie). "
                + "Sistemul a fost modificat sau e corupt. Nu folosi telefonul pentru bănci până nu reinstalezi firmware-ul oficial.", 3, true));
        } else if ("orange".equals(vbs) || "0".equals(locked) || "unlocked".equals(vbmeta)) {
            h.take(25, "Bootloader deblocat");
            h.rows.add(new Verdict.Item("🔓", "Bootloader", "deblocat", "Bootloader-ul e deblocat: oricine are telefonul în mână câteva minute poate schimba sistemul "
                + "fără să-ți șteargă datele, iar Android nu mai poate garanta că sistemul e cel original. Dacă nu l-ai deblocat tu (ROM modificat), "
                + "e un semn rău. Se reblochează doar cu firmware-ul oficial instalat (altfel telefonul nu mai pornește).", 3, true));
        } else if ("yellow".equals(vbs)) {
            h.rows.add(new Verdict.Item("🔒", "Bootloader", "blocat (cheie proprie)", "Bootloader blocat cu o cheie a sistemului de operare instalat "
                + "(de exemplu GrapheneOS). E sigur: sistemul este verificat la fiecare pornire.", 0, true));
        } else if ("green".equals(vbs) || "1".equals(locked) || "locked".equals(vbmeta)) {
            h.rows.add(new Verdict.Item("🔒", "Bootloader", "blocat", "Bootloader blocat: sistemul e verificat la fiecare pornire.", 0, true));
        } else {
            h.rows.add(new Verdict.Item("❔", "Bootloader", "necunoscut", "Telefonul nu arată starea bootloader-ului aplicațiilor (normal pe unele modele).", 1, false));
        }

        // 2. security patch age
        Date patch = null;
        try { if (d.securityPatch != null && d.securityPatch.length() >= 10) patch = new SimpleDateFormat("yyyy-MM-dd", Locale.ROOT).parse(d.securityPatch.substring(0, 10)); }
        catch (Exception ignored) {}
        if (patch != null) {
            int days = (int) Math.max(0, (d.now - patch.getTime()) / (24L * 3600 * 1000));
            h.patchDays = days;
            String when = d.securityPatch.substring(0, 10);
            if (days > 365) {
                h.take(25, "Actualizare de securitate veche de peste un an (" + when + ")");
                h.rows.add(new Verdict.Item("🩹", "Actualizare de securitate", "foarte veche", "Ultima actualizare de securitate e din " + when + " (" + days + " zile). "
                    + "Breșele cunoscute de atunci (inclusiv cele folosite de exploit-urile de root) nu sunt reparate. Caută actualizări în Setări › Sistem; "
                    + "dacă producătorul nu mai oferă, telefonul nu mai e sigur pentru bănci.", 3, true));
            } else if (days > 180) {
                h.take(15, "Actualizare de securitate mai veche de 6 luni (" + when + ")");
                h.rows.add(new Verdict.Item("🩹", "Actualizare de securitate", "veche", "Ultima actualizare de securitate: " + when + " (" + days + " zile). Caută actualizări în Setări › Sistem.", 2, true));
            } else if (days > 90) {
                h.take(5, "Actualizare de securitate mai veche de 3 luni (" + when + ")");
                h.rows.add(new Verdict.Item("🩹", "Actualizare de securitate", "de " + days + " zile", "Ultima actualizare de securitate: " + when + ". Verifică dacă există una nouă.", 1, true));
            } else {
                h.rows.add(new Verdict.Item("🩹", "Actualizare de securitate", "la zi", "Ultima actualizare de securitate: " + when + ".", 0, true));
            }
        }

        // 3. root
        boolean root = !d.suFiles.isEmpty() || !d.rootApps.isEmpty();
        if (root) {
            List<String> what = new ArrayList<String>(d.suFiles); what.addAll(d.rootApps);
            h.take(30, "Telefonul are root");
            h.rows.add(new Verdict.Item("⚠", "Root", "da", "Am găsit semne de root: " + String.join(", ", what) + ". Cu root, orice aplicație căreia îi dai acces "
                + "poate face orice pe telefon, iar aplicațiile bancare pot refuza să meargă. Dacă nu l-ai pus tu, e un semn de compromitere.", 3, true));
        } else {
            h.rows.add(new Verdict.Item("✓", "Root", "nu", "Nu am găsit programul „su” sau aplicații de root.", 0, false));
        }

        // 4. how the system was built
        String tags = d.buildTags == null ? "" : d.buildTags;
        boolean debuggable = "1".equals(d.props.get("ro.debuggable")), insecure = "0".equals(d.props.get("ro.secure"));
        if (tags.contains("test-keys") || d.platformTestKey) {
            h.take(15, "Sistem semnat cu chei publice de test");
            h.rows.add(new Verdict.Item("🔑", "Semnătura sistemului", "chei de test", "Sistemul e semnat cu cheile publice de test din Android (AOSP), pe care le are oricine. "
                + "Așa pot fi instalate aplicații „de sistem” false. E tipic pentru tablete și TV box-uri ieftine fără certificare Google, unde s-au găsit "
                + "backdoor-uri din fabrică (Keenadu, BADBOX, Vo1d).", 2, true));
        }
        if (d.testKeySystemApps > 0 && !d.platformTestKey)
            h.rows.add(new Verdict.Item("🔑", "Aplicații de sistem cu chei de test", String.valueOf(d.testKeySystemApps),
                d.testKeySystemApps + " aplicații de sistem sunt semnate cu chei publice de test AOSP. Merită verificate.", 1, true));
        if (debuggable || insecure) {
            h.take(20, "Sistem de dezvoltare (depanabil)");
            h.rows.add(new Verdict.Item("🛠", "Tip de sistem", "de dezvoltare", "Sistemul e o versiune de dezvoltare (ro.debuggable / ro.secure): protecțiile Android sunt slăbite. "
                + "Telefoanele cumpărate din magazin nu ar trebui să aibă așa ceva.", 2, true));
        }
        if (d.adbEnabled) {
            h.take(5, "Depanarea USB e pornită");
            h.rows.add(new Verdict.Item("🔌", "Depanare USB", "pornită", "Depanarea USB (Opțiuni dezvoltator) e pornită. Dacă nu o folosești, oprește-o: "
                + "un calculator sau încărcător public poate controla telefonul dacă accepți din greșeală.", 1, true));
        }
        h.score = Math.max(0, h.score);
        return h;
    }

    // =================================================================== GhostBroker-type lures

    /**
     * Words that say "investment / trading / crypto exchange" in an app's name or package. The real apps of this kind
     * come from an official store; one installed from a link someone sent is the classic "pig-butchering" lure
     * (GhostBroker came as the fake trading platform AuroraEx, invitation only).
     */
    private static final String[] INVEST_WORDS = {
        "invest", "trading", "trader", "broker", "forex", "crypto", "bitcoin", "btc", "usdt", "tether", "stock", "stocks",
        "futures", "bursa", "exchange", "wealth", "profit", "capital", "finance", "fintech", "asset", "assets", "coin",
        "token", "defi", "wallet", "auroraex", "bourse", "actiuni", "acțiuni", "investitii", "investiții", "tranzactionare", "tranzacționare"
    };

    private static final java.util.Set<String> GLUED = new java.util.HashSet<String>(java.util.Arrays.asList(
        "invest", "trading", "trader", "broker", "forex", "crypto", "bitcoin", "futures", "exchange", "auroraex"));

    /** The investment-like word found in the label or package, or null. */
    static String investmentWord(String label, String pkg) {
        String text = ((label == null ? "" : label) + " " + (pkg == null ? "" : pkg)).toLowerCase(Locale.ROOT);
        String[] tokens = text.split("[^\\p{L}\\p{N}]+");
        for (String t : tokens) {
            if (t.isEmpty()) continue;
            for (String w : INVEST_WORDS) {
                if (t.equals(w)) return w;
                // glued words ("auroraex", "cryptotrade", "investpro"): only the long, specific words
                if (GLUED.contains(w) && t.length() > w.length() && (t.startsWith(w) || t.endsWith(w))) return w;
            }
            if (t.length() >= 5 && t.endsWith("ex") && (text.contains("trad") || text.contains("invest") || text.contains("crypto"))) return t;
        }
        return null;
    }

    // =================================================================== plain next steps

    /** Clear steps for an infected system app: Kira can disable/limit it, not delete it. */
    static String disableSteps(String label, String pkg, String family) {
        return "Ce poți face (Kira nu poate șterge aplicațiile de sistem; nici un antivirus fără root nu poate):\n\n"
            + "1. Apasă „Deschide în Setări” și alege „Dezactivează” (sau „Oprire forțată”, apoi retrage toate permisiunile).\n"
            + "2. Dacă butonul „Dezactivează” e gri: cere ajutorul cuiva cu un calculator și rulează comanda de mai jos (butonul „Copiază comanda”). "
            + "Nu șterge nimic, doar o oprește; se poate anula oricând.\n"
            + "   adb shell pm disable-user --user 0 " + pkg + "\n"
            + "3. Lasă pornit filtrul web Kira: serverele cunoscute ale " + (family == null ? "backdoor-ului" : family) + " sunt blocate.\n"
            + "4. Resetarea din fabrică NU ajută: aplicația stă în partiția de sistem și revine. Caută o actualizare de firmware oficială, "
            + "contactează vânzătorul sau producătorul (cere înlocuirea sau returul) și nu folosi telefonul pentru bănci sau parole până atunci.\n"
            + "5. Schimbă parolele importante de pe un alt dispozitiv curat.";
    }
}
