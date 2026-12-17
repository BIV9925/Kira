package com.kira.mobile;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 2.6.0: "are these permissions justified?" for one app, offline. Two independent parts:
 * <ol>
 *  <li><b>App type</b> (assets/rules/app_types.txt): Kira guesses what kind of app it is (a flashlight, a messenger, a bank…)
 *      from its name, package, components and declared category, and marks every sensitive permission that is not
 *      normal for that kind of app ("a flashlight that reads SMS"). This part explains itself in plain words.</li>
 *  <li><b>AI model</b> (assets/ml/kira_perm.txt): logistic regression trained on 29,332 apps (NATICUSdroid, benign vs malware,
 *      2010-2019). It gives the probability that the whole permission set looks like the malware it was trained on.</li>
 * </ol>
 * Neither part alone makes an app "Suspect": a sensitive permission is often legitimate (a health app reading SMS for a
 * watch, a parental app using the microphone). AppScanner uses them only as "Atenție" signs, and only for apps from outside
 * official stores. Pure Java (no Android classes), so the offline tests check it on the computer.
 */
public final class PermissionAudit {

    // ------------------------------------------------------------------ catalogue of sensitive permissions

    public static final class Perm {
        public final String key, group, icon, name, normalFor, risk;
        /** 1 = low, 2 = medium, 3 = high (can spy, steal codes or take over the phone). */
        public final int sensitivity;
        Perm(String key, String group, String icon, String name, int s, String normalFor, String risk) {
            this.key = key; this.group = group; this.icon = icon; this.name = name; this.sensitivity = s; this.normalFor = normalFor; this.risk = risk;
        }
    }

    private static final String P = "android.permission.";
    public static final String A11Y = "special:accessibility", NOTIF = "special:notifications", ADMIN = "special:device_admin";

    static final Perm[] CATALOG = {
        new Perm(P + "READ_SMS", "sms", "💬", "Citește SMS-urile", 3, "aplicații de mesaje, backup, ceasuri inteligente", "poate citi codurile primite de la bancă"),
        new Perm(P + "RECEIVE_SMS", "sms", "💬", "Primește SMS-uri", 3, "aplicații de mesaje, confirmarea automată a codurilor", "poate intercepta codurile bancare"),
        new Perm(P + "SEND_SMS", "sms", "💬", "Trimite SMS-uri", 3, "aplicații de mesaje, alarme de urgență", "poate trimite SMS-uri cu plată (abonamente premium)"),
        new Perm(P + "RECEIVE_MMS", "sms", "💬", "Primește MMS-uri", 2, "aplicații de mesaje", "vede mesajele multimedia primite"),
        new Perm(P + "READ_CONTACTS", "contacts", "👥", "Citește contactele", 3, "mesagerie, apeluri, rețele sociale", "poate copia lista ta de contacte"),
        new Perm(P + "WRITE_CONTACTS", "contacts", "👥", "Modifică contactele", 2, "agende, mesagerie", "poate schimba sau șterge contacte"),
        new Perm(P + "READ_CALL_LOG", "calllog", "📞", "Jurnalul de apeluri", 3, "aplicații de telefon, blocare spam, ceasuri inteligente", "vede pe cine suni și cine te sună"),
        new Perm(P + "WRITE_CALL_LOG", "calllog", "📞", "Modifică jurnalul de apeluri", 2, "aplicații de telefon", "poate șterge urme ale apelurilor"),
        new Perm(P + "PROCESS_OUTGOING_CALLS", "calllog", "📞", "Vede apelurile pe care le faci", 3, "aplicații de telefon", "vede și poate redirecționa apelurile"),
        new Perm(P + "READ_PHONE_STATE", "phone", "📱", "Starea telefonului", 2, "aplicații de apel, pauză la apel", "poate afla identificatori ai telefonului"),
        new Perm(P + "READ_PHONE_NUMBERS", "phone", "📱", "Numărul tău de telefon", 2, "mesagerie, aplicații de operator", "află numărul tău"),
        new Perm(P + "CALL_PHONE", "phone", "☎️", "Face apeluri", 2, "aplicații de telefon, agende", "poate suna fără să apeși (numere cu plată)"),
        new Perm(P + "ANSWER_PHONE_CALLS", "phone", "☎️", "Răspunde la apeluri", 2, "ceasuri, mașină, automatizări", "poate răspunde în locul tău"),
        new Perm(P + "RECORD_AUDIO", "mic", "🎤", "Microfon", 3, "apeluri, notițe vocale, asistenți", "te poate asculta când e pornită"),
        new Perm(P + "CAMERA", "camera", "📷", "Cameră", 3, "foto, video, scanare coduri, lanternă", "poate face poze/filmări când e deschisă"),
        new Perm(P + "ACCESS_FINE_LOCATION", "location", "📍", "Locație exactă", 3, "hărți, livrări, sport, vreme", "știe unde ești"),
        new Perm(P + "ACCESS_COARSE_LOCATION", "location", "📍", "Locație aproximativă", 2, "vreme, știri locale, magazine", "știe în ce zonă ești"),
        new Perm(P + "ACCESS_BACKGROUND_LOCATION", "bglocation", "📍", "Locație în fundal", 3, "navigație, sport, localizarea copilului", "știe unde ești și când nu folosești aplicația"),
        new Perm(P + "SYSTEM_ALERT_WINDOW", "overlay", "🪟", "Ferestre peste alte aplicații", 3, "bule de chat, ecrane plutitoare", "poate acoperi aplicația băncii cu un ecran fals"),
        new Perm(P + "REQUEST_INSTALL_PACKAGES", "install", "📦", "Instalează alte aplicații", 3, "magazine de aplicații, browsere, manageri de fișiere", "poate aduce alte aplicații (dropper)"),
        new Perm(P + "BODY_SENSORS", "sensors", "❤️", "Senzori corporali", 2, "sănătate, ceasuri inteligente", "date despre sănătatea ta"),
        new Perm(P + "BODY_SENSORS_BACKGROUND", "sensors", "❤️", "Senzori corporali în fundal", 2, "sănătate, ceasuri inteligente", "date despre sănătatea ta, permanent"),
        new Perm(P + "ACTIVITY_RECOGNITION", "sensors", "🚶", "Activitate fizică", 1, "pași, sport", "știe când mergi, alergi sau conduci"),
        new Perm(P + "QUERY_ALL_PACKAGES", "apps", "🔎", "Vede toate aplicațiile instalate", 2, "antivirusuri, launchere", "îți poate afla aplicațiile (bancare etc.)"),
        new Perm(P + "PACKAGE_USAGE_STATS", "usage", "📊", "Statistici de utilizare", 2, "control parental, economisire baterie, antivirusuri", "vede ce aplicații folosești și cât"),
        new Perm(P + "MANAGE_EXTERNAL_STORAGE", "storage", "🗂", "Toate fișierele", 2, "manageri de fișiere, antivirusuri, backup", "poate citi orice document sau poză"),
        new Perm(P + "READ_EXTERNAL_STORAGE", "storage", "🗂", "Fișiere și poze", 1, "galerii, editoare, mesagerie", "vede pozele și documentele"),
        new Perm(P + "READ_MEDIA_IMAGES", "storage", "🖼", "Poze", 1, "galerii, editoare, mesagerie", "vede pozele tale"),
        new Perm(P + "READ_MEDIA_VIDEO", "storage", "🎞", "Filmări", 1, "galerii, editoare, mesagerie", "vede filmările tale"),
        new Perm(P + "READ_MEDIA_AUDIO", "storage", "🎵", "Fișiere audio", 1, "playere de muzică", "vede înregistrările audio"),
        new Perm(P + "READ_CALENDAR", "calendar", "📅", "Citește calendarul", 2, "calendare, e-mail, asistenți", "vede întâlnirile tale"),
        new Perm(P + "WRITE_CALENDAR", "calendar", "📅", "Modifică calendarul", 1, "calendare, e-mail", "poate adăuga sau șterge evenimente"),
        new Perm(P + "GET_ACCOUNTS", "accounts", "👤", "Conturile de pe telefon", 1, "e-mail, sincronizare", "vede adresele conturilor tale"),
        new Perm(P + "BLUETOOTH_SCAN", "nearby", "📶", "Caută dispozitive Bluetooth", 1, "căști, ceasuri, boxe", "poate afla ce dispozitive sunt în jur"),
        new Perm(P + "BLUETOOTH_CONNECT", "nearby", "📶", "Se conectează la Bluetooth", 1, "căști, ceasuri, boxe, mașină", "vede dispozitivele tale asociate"),
        new Perm(P + "NEARBY_WIFI_DEVICES", "nearby", "📶", "Dispozitive Wi-Fi din jur", 1, "imprimante, televizoare, camere", "poate afla ce e în rețeaua ta"),
        new Perm(P + "WRITE_SETTINGS", "settings", "⚙️", "Modifică setările sistemului", 1, "luminozitate, sonerii, automatizări", "poate schimba setări ale telefonului"),
        new Perm(A11Y, "a11y", "♿", "Serviciu de accesibilitate", 3, "cititoare de ecran, manageri de parole, automatizări", "poate vedea tot ce e pe ecran și apăsa în locul tău"),
        new Perm(NOTIF, "notif", "🔔", "Acces la notificări", 3, "ceasuri inteligente, mesagerie, automatizări", "citește codurile și mesajele din notificări"),
        new Perm(ADMIN, "admin", "🛡", "Administrator dispozitiv", 3, "aplicații de serviciu, „găsește-mi telefonul”", "poate bloca telefonul și se dezinstalează greu"),
    };
    private static final Map<String, Perm> BY_KEY = new HashMap<String, Perm>();
    static { for (Perm p : CATALOG) BY_KEY.put(p.key, p); }

    public static Perm perm(String permission) { return BY_KEY.get(permission); }

    /** Display name for a group ("SMS", "contacte"…), used in one-line summaries. */
    public static String groupName(String g) {
        switch (g) {
            case "sms": return "SMS"; case "contacts": return "contacte"; case "calllog": return "jurnalul de apeluri";
            case "phone": return "telefon"; case "mic": return "microfon"; case "camera": return "cameră";
            case "location": return "locație"; case "bglocation": return "locație în fundal"; case "overlay": return "ferestre peste alte aplicații";
            case "install": return "instalare de aplicații"; case "sensors": return "senzori"; case "apps": return "lista aplicațiilor";
            case "usage": return "statistici de utilizare"; case "storage": return "fișiere"; case "calendar": return "calendar";
            case "accounts": return "conturi"; case "nearby": return "dispozitive din jur"; case "settings": return "setări";
            case "a11y": return "accesibilitate"; case "notif": return "notificări"; case "admin": return "administrator dispozitiv";
            default: return g;
        }
    }

    // ------------------------------------------------------------------ app types

    public static final class AppType {
        public final String id, name;
        final List<String> keywords = new ArrayList<String>();
        public final Set<String> normal = new HashSet<String>(), possible = new HashSet<String>();
        AppType(String id, String name) { this.id = id; this.name = name; }
        public boolean expects(String group) { return normal.contains(group) || possible.contains(group) || "storage".equals(group) || "accounts".equals(group); }
    }

    private final List<AppType> types = new ArrayList<AppType>();
    private final Map<String, AppType> typeById = new HashMap<String, AppType>();

    // ------------------------------------------------------------------ AI model

    private final Map<String, Float> weights = new HashMap<String, Float>();
    private float bias;
    /** Probability thresholds measured on the training data (5-fold): attention = 5% of normal apps above it, high = 1%. */
    public float attention = 0.5f, high = 0.9f;
    /** Measured on held-out apps: accuracy at 0.5, share of malware found above "attention" and above "high". */
    public float accuracy, foundAttention, foundHigh;

    public PermissionAudit(InputStream typesFile, InputStream modelFile) throws IOException {
        if (typesFile != null) readTypes(typesFile);
        if (modelFile != null) readModel(modelFile);
    }

    public boolean hasModel() { return !weights.isEmpty(); }
    public int typeCount() { return types.size(); }
    public AppType type(String id) { return typeById.get(id); }

    private void readTypes(InputStream in) throws IOException {
        BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
        for (String line; (line = r.readLine()) != null; ) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            String[] p = line.split("\\|", -1);
            if (p.length < 5) continue;
            AppType t = new AppType(p[0].trim(), p[1].trim());
            for (String k : p[2].split(",")) { k = k.trim().toLowerCase(Locale.ROOT); if (!k.isEmpty()) t.keywords.add(k); }
            for (String g : p[3].split(",")) { g = g.trim(); if (!g.isEmpty()) t.normal.add(g); }
            for (String g : p[4].split(",")) { g = g.trim(); if (!g.isEmpty()) t.possible.add(g); }
            types.add(t); typeById.put(t.id, t);
        }
    }

    private void readModel(InputStream in) throws IOException {
        BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
        for (String line; (line = r.readLine()) != null; ) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            String[] p = line.split("\\s+");
            try {
                if (p[0].equals("w") && p.length == 3) weights.put(p[1], Float.parseFloat(p[2]));
                else if (p.length == 2) {
                    float v = Float.parseFloat(p[1]);
                    switch (p[0]) {
                        case "bias": bias = v; break;
                        case "attention": attention = v; break;
                        case "high": high = v; break;
                        case "accuracy": accuracy = v; break;
                        case "found_attention": foundAttention = v; break;
                        case "found_high": foundHigh = v; break;
                        default: break;
                    }
                }
            } catch (NumberFormatException ignored) {}
        }
    }

    /** Probability (0..1) that the permission set looks like the malware the model was trained on; -1 without a model. */
    public float modelScore(Set<String> requested) {
        if (weights.isEmpty()) return -1f;
        double s = bias;
        for (String p : requested) { Float w = weights.get(p); if (w != null) s += w; }
        return (float) (1.0 / (1.0 + Math.exp(-s)));
    }

    /** The requested permissions that raised the model score the most, in plain names. */
    public List<String> modelFactors(Set<String> requested, int max) {
        List<Map.Entry<String, Float>> l = new ArrayList<Map.Entry<String, Float>>();
        for (String p : requested) { Float w = weights.get(p); if (w != null && w > 0.3f) l.add(new java.util.AbstractMap.SimpleEntry<String, Float>(p, w)); }
        Collections.sort(l, new Comparator<Map.Entry<String, Float>>() {
            @Override public int compare(Map.Entry<String, Float> a, Map.Entry<String, Float> b) { return Float.compare(b.getValue(), a.getValue()); }
        });
        List<String> out = new ArrayList<String>();
        for (Map.Entry<String, Float> e : l) {
            if (out.size() >= max) break;
            Perm p = perm(e.getKey());
            out.add(p != null ? p.name : shortName(e.getKey()));
        }
        return out;
    }

    static String shortName(String permission) {
        int i = permission.lastIndexOf('.');
        return i >= 0 ? permission.substring(i + 1) : permission;
    }

    // ------------------------------------------------------------------ audit

    /** What AppScanner knows about one app. Android-free so that the tests can build it. */
    public static final class Input {
        public String packageName = "", label = "";
        /** ApplicationInfo.category (Android 8+): 0 game, 1 audio, 2 video, 3 image, 4 social, 5 news, 6 maps, 7 productivity, 8 accessibility; -1 = none. */
        public int category = -1;
        public final Set<String> requested = new LinkedHashSet<String>(), granted = new HashSet<String>();
        public boolean hasA11y, a11yOn, hasNotif, notifOn, hasAdmin, adminOn;
        /** Components that say what the app is: a keyboard (IME), a VPN, a live wallpaper, the default SMS app. */
        public boolean ime, vpn, wallpaper, defaultSms;
        /** false = APK file that is not installed (permissions are only "cerute"). */
        public boolean installed = true;
    }

    public static final class Row {
        public final Perm perm;
        public boolean requested = true, granted, active;
        public String state = "";
        public String unusual;   // null = normal for this type of app (or type unknown)
        Row(Perm p) { perm = p; }
        /** Short state shown at the right of the row. */
        public String stateShort() { return state; }
        /** Text shown when the row is tapped. */
        public String explanation() {
            StringBuilder b = new StringBuilder();
            b.append("La ce folosește de obicei: ").append(perm.normalFor).append(".\nRisc: ").append(perm.risk).append('.');
            if (unusual != null) b.append("\n⚠ ").append(unusual);
            return b.toString();
        }
    }

    public static final class Report {
        public AppType type;
        /** How the type was found: "nume", "componentă", "categorie" or null. */
        public String typeSource;
        public final List<Row> rows = new ArrayList<Row>();
        public final List<Row> unusual = new ArrayList<Row>();
        public float model = -1f;
        public final List<String> modelFactors = new ArrayList<String>();
        /** 0 = nothing unusual, 1 = something unusual (privacy note), 2 = several highly sensitive permissions not justified. */
        public int level;
        public int grantedCount() { int n = 0; for (Row r : rows) if (r.granted || r.active) n++; return n; }
        /** Unique unusual groups, most sensitive first, in plain words. */
        public List<String> unusualGroups() {
            Set<String> s = new LinkedHashSet<String>();
            for (Row r : unusual) s.add(groupName(r.perm.group));
            return new ArrayList<String>(s);
        }
    }

    public Report audit(Input in) {
        Report rep = new Report();
        guessType(in, rep);
        for (Perm p : CATALOG) {
            Row row = new Row(p);
            if (A11Y.equals(p.key)) { if (!in.hasA11y) continue; row.active = in.a11yOn; }
            else if (NOTIF.equals(p.key)) { if (!in.hasNotif) continue; row.active = in.notifOn; }
            else if (ADMIN.equals(p.key)) { if (!in.hasAdmin) continue; row.active = in.adminOn; }
            else { if (!in.requested.contains(p.key)) continue; row.granted = in.granted.contains(p.key); }
            boolean special = p.key.startsWith("special:");
            if (!in.installed) row.state = "cerută";
            else if (special) row.state = row.active ? "ACTIVĂ" : "oprită";
            else row.state = row.granted ? "permisă" : "nepermisă";
            if (rep.type != null && !rep.type.expects(p.group) && p.sensitivity >= 2
                && !("sms".equals(p.group) && in.defaultSms))
                row.unusual = "Neobișnuit pentru " + rep.type.name + ": de obicei nu are nevoie de " + groupName(p.group) + ".";
            rep.rows.add(row);
        }
        // granted / active first, then the most sensitive
        Collections.sort(rep.rows, new Comparator<Row>() {
            @Override public int compare(Row a, Row b) {
                int ga = a.granted || a.active ? 1 : 0, gb = b.granted || b.active ? 1 : 0;
                if (ga != gb) return gb - ga;
                return b.perm.sensitivity - a.perm.sensitivity;
            }
        });
        int highUnusual = 0, highUnusualGranted = 0;
        Set<String> groupsSeen = new HashSet<String>();
        for (Row r : rep.rows) if (r.unusual != null) {
            rep.unusual.add(r);
            if (r.perm.sensitivity >= 3 && groupsSeen.add(r.perm.group)) { highUnusual++; if (r.granted || r.active || !in.installed) highUnusualGranted++; }
        }
        rep.model = modelScore(in.requested);
        rep.modelFactors.addAll(modelFactors(in.requested, 4));
        if (highUnusual >= 2 || (highUnusualGranted >= 1 && rep.model >= attention)) rep.level = 2;
        else if (!rep.unusual.isEmpty()) rep.level = 1;
        return rep;
    }

    /** Guesses the kind of app. Order: words in the name/package, then components, then the declared category. */
    void guessType(Input in, Report rep) {
        List<String> tokens = tokens(in.label + " " + in.packageName.replace('.', ' '));
        String pkg = in.packageName.toLowerCase(Locale.ROOT);
        for (AppType t : types) {
            for (String k : t.keywords) {
                if (matches(k, tokens, pkg)) { rep.type = t; rep.typeSource = "nume"; return; }
            }
        }
        String byComponent = in.ime ? "keyboard" : in.vpn ? "security" : in.wallpaper ? "wallpaper" : in.defaultSms ? "messaging" : null;
        if (byComponent != null && typeById.containsKey(byComponent)) { rep.type = typeById.get(byComponent); rep.typeSource = "componentă"; return; }
        String byCategory = null;
        switch (in.category) {
            case 0: byCategory = "game"; break;
            case 1: byCategory = "music"; break;
            case 2: byCategory = "video"; break;
            case 3: byCategory = "camera"; break;
            case 4: byCategory = "social"; break;
            case 5: byCategory = "news"; break;
            case 6: byCategory = "maps"; break;
            case 7: byCategory = "email"; break;
            case 8: byCategory = "automation"; break;
            default: break;
        }
        if (byCategory != null && typeById.containsKey(byCategory)) { rep.type = typeById.get(byCategory); rep.typeSource = "categorie"; }
    }

    private static boolean matches(String k, List<String> tokens, String pkg) {
        if (k.indexOf('.') >= 0) return pkg.equals(k) || pkg.startsWith(k + ".") || pkg.contains("." + k + ".") || pkg.endsWith("." + k);
        for (String t : tokens) {
            if (t.equals(k)) return true;
            if (k.length() >= 5 && t.contains(k)) return true;
            if (k.length() == 4 && t.startsWith(k)) return true;
        }
        return false;
    }

    static List<String> tokens(String s) {
        String n = Normalizer.normalize(s == null ? "" : s, Normalizer.Form.NFD).replaceAll("\\p{M}+", "").toLowerCase(Locale.ROOT);
        List<String> out = new ArrayList<String>();
        for (String t : n.split("[^a-z0-9]+")) if (!t.isEmpty()) out.add(t);
        // "FindMyKids" style names joined together are covered by the 5+ letter rule
        return out;
    }

    // ------------------------------------------------------------------ plain-language summary (simple view)

    /** One line about privacy for the simple view: tone 0 = ok, 1 = info, 2 = warning; plus the text. */
    public static final class Line {
        public final int tone; public final String icon, text;
        /** 2.6.1: the complete list, shown when the line is tapped (null = nothing more to show). */
        public String detail;
        Line(int tone, String icon, String text) { this.tone = tone; this.icon = icon; this.text = text; }
        Line(int tone, String icon, String text, String detail) { this(tone, icon, text); this.detail = detail; }
    }

    /** Short privacy lines: trackers that send data to ad companies, permissions unusual for the type of app. */
    public static List<Line> privacyLines(Report rep, TrackerDetector.Result tr) {
        List<Line> out = new ArrayList<Line>();
        if (tr != null) {
            // 2.6.1: three groups, each with the COMPLETE list one tap away (Kyoto: "vreau să arate toți urmăritorii")
            List<TrackerDetector.Tracker> ads = new ArrayList<TrackerDetector.Tracker>(), stats = new ArrayList<TrackerDetector.Tracker>(),
                crash = new ArrayList<TrackerDetector.Tracker>();
            for (TrackerDetector.Tracker t : tr.found)
                (TrackerDetector.adLike(t.category) ? ads : "rapoarte de blocare".equals(t.category) ? crash : stats).add(t);
            if (!ads.isEmpty())
                out.add(new Line(2, "🎯", "Trimite date la " + count(ads.size(), "firmă", "firme") + " de reclame sau profilare: " + shortList(ads) + ".", fullList(ads)));
            if (!stats.isEmpty())
                out.add(new Line(1, "📈", (ads.isEmpty() ? "Trimite" : "Plus") + " statistici despre cum o folosești la " + count(stats.size(), "firmă", "firme")
                    + ": " + shortList(stats) + ".", fullList(stats)));
            if (!crash.isEmpty())
                out.add(new Line(1, "🛠", "Rapoarte de blocare la " + count(crash.size(), "firmă", "firme") + ": " + shortList(crash)
                    + ". Când aplicația se blochează, trimite producătorului ce s-a întâmplat, ca să repare problema; de obicei inofensiv.", fullList(crash)));
            if (tr.found.isEmpty())
                out.add(new Line(0, "✓", tr.limited ? "Nu am găsit urmăritori cunoscuți în partea de cod citită." : "Nu am găsit urmăritori cunoscuți în cod."));
        }
        if (rep != null) {
            List<String> g = rep.unusualGroups();
            if (!g.isEmpty())
                out.add(new Line(rep.level >= 2 ? 2 : 1, "⚠", "Cere lucruri neobișnuite pentru " + rep.type.name + ": " + names(g, 4) + "."));
            else if (rep.type != null && !rep.rows.isEmpty())
                out.add(new Line(0, "✓", "Permisiunile se potrivesc cu " + rep.type.name + "."));
        }
        return out;
    }

    private static String count(int n, String one, String many) { return n == 1 ? "o " + one : n + " " + many; }

    /** First three names; with more, "… și încă N (apasă pentru toate)". */
    static String shortList(List<TrackerDetector.Tracker> l) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < l.size() && i < 3; i++) { if (i > 0) b.append(", "); b.append(l.get(i).name); }
        if (l.size() > 3) b.append(" și încă ").append(l.size() - 3).append(" (apasă pentru toate)");
        return b.toString();
    }

    /** Every tracker of the group, one per line, with what it does. */
    static String fullList(List<TrackerDetector.Tracker> l) {
        StringBuilder b = new StringBuilder();
        String lastCat = null;
        for (TrackerDetector.Tracker t : l) {
            if (!t.category.equals(lastCat)) {
                if (b.length() > 0) b.append('\n');
                b.append(Character.toUpperCase(t.category.charAt(0))).append(t.category.substring(1)).append(": ")
                    .append(TrackerDetector.explain(t.category)).append('\n');
                lastCat = t.category;
            }
            b.append("• ").append(t.name).append('\n');
        }
        return b.toString().trim();
    }

    static String names(List<String> l, int max) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < l.size() && i < max; i++) { if (i > 0) b.append(", "); b.append(l.get(i)); }
        if (l.size() > max) b.append(" și încă ").append(l.size() - max);
        return b.toString();
    }

    /** Text for the Pro report about the AI model, with its measured accuracy (honest about what it is). */
    public String modelText(Report rep) {
        if (rep.model < 0) return "Modelul AI pentru permisiuni nu este disponibil.";
        int pct = Math.round(rep.model * 100);
        String band = rep.model >= high ? "foarte asemănător" : rep.model >= attention ? "asemănător" : "nu seamănă";
        StringBuilder b = new StringBuilder();
        b.append("Model AI (permisiuni): ").append(pct).append("% — setul de permisiuni ").append(band)
            .append(rep.model >= attention ? " cu al aplicațiilor malware din antrenare." : " cu al aplicațiilor malware din antrenare.");
        if (!rep.modelFactors.isEmpty() && rep.model >= attention) b.append("\nCe a contat cel mai mult: ").append(names(rep.modelFactors, 4)).append('.');
        b.append("\nAntrenat pe 29.332 de aplicații (2010-2019, setul NATICUSdroid). Pe aplicații nevăzute la antrenare: acuratețe ")
            .append(Math.round(accuracy * 1000) / 10f).append("%; peste pragul de atenție găsește ").append(Math.round(foundAttention * 100))
            .append("% din malware, cu 5% alarme pe aplicații normale. Singur NU dovedește nimic: aplicațiile noi și cele legitime cu multe funcții pot ieși mari.");
        return b.toString();
    }

    /** All known groups (for tests and documentation). */
    static final List<String> GROUPS = Arrays.asList("sms", "contacts", "calllog", "phone", "mic", "camera", "location", "bglocation", "overlay",
        "install", "sensors", "apps", "storage", "calendar", "accounts", "nearby", "a11y", "notif", "admin", "usage", "settings");
}
