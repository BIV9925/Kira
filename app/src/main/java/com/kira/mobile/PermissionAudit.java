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
        new Perm(P + "ACCESS_LOCAL_NETWORK", "nearby", "📶", "Dispozitive din rețeaua ta", 1, "imprimante, televizoare, boxe, camere de acasă", "poate afla ce aparate ai în rețeaua de acasă și poate vorbi cu ele"),
        new Perm(P + "POST_NOTIFICATIONS", "alerts", "🔔", "Trimite notificări", 1, "aproape orice aplicație", "te poate deranja cu reclame sau cu mesaje false"),
        new Perm(P + "WRITE_SETTINGS", "settings", "⚙️", "Modifică setările sistemului", 1, "luminozitate, sonerii, automatizări", "poate schimba setări ale telefonului"),
        new Perm(A11Y, "a11y", "♿", "Serviciu de accesibilitate", 3, "cititoare de ecran, manageri de parole, automatizări", "poate vedea tot ce e pe ecran și apăsa în locul tău"),
        new Perm(NOTIF, "notif", "🔔", "Acces la notificări", 3, "ceasuri inteligente, mesagerie, automatizări", "citește codurile și mesajele din notificări"),
        new Perm(ADMIN, "admin", "🛡", "Administrator dispozitiv", 3, "aplicații de serviciu, „găsește-mi telefonul”", "poate bloca telefonul și se dezinstalează greu"),
    };
    private static final Map<String, Perm> BY_KEY = new HashMap<String, Perm>();
    static { for (Perm p : CATALOG) BY_KEY.put(p.key, p); }

    public static Perm perm(String permission) { return BY_KEY.get(permission); }

    // ------------------------------------------------------------------ 3.0.0: where each permission is found in Android

    /** Permissions of the usual page of an app, access given in separate Android screens, and what is only listed under "all permissions". */
    public static final int USUAL = 0, SPECIAL = 1, LISTED = 2;

    private static final Map<String, String> SPECIAL_PLACE = new HashMap<String, String>();
    static {
        SPECIAL_PLACE.put(P + "SYSTEM_ALERT_WINDOW", "afișarea peste alte aplicații");
        SPECIAL_PLACE.put(P + "REQUEST_INSTALL_PACKAGES", "instalarea aplicațiilor necunoscute");
        SPECIAL_PLACE.put(P + "MANAGE_EXTERNAL_STORAGE", "accesul la toate fișierele");
        SPECIAL_PLACE.put(P + "WRITE_SETTINGS", "modificarea setărilor de sistem");
        SPECIAL_PLACE.put(P + "PACKAGE_USAGE_STATS", "accesul la datele de utilizare");
        SPECIAL_PLACE.put(NOTIF, "accesul la notificări");
    }

    static int access(Perm p) {
        if (SPECIAL_PLACE.containsKey(p.key) || p.key.startsWith("special:")) return SPECIAL;
        return p.key.equals(P + "QUERY_ALL_PACKAGES") ? LISTED : USUAL;
    }

    /** Where the switch is. Menu names differ between phones, so the words are the ones to look for, not an exact path. */
    static String place(Perm p) {
        if (A11Y.equals(p.key)) return "Setări › Accesibilitate › aplicații descărcate sau servicii instalate";
        if (ADMIN.equals(p.key)) return "Setări › Securitate › administratori dispozitiv (caută „administrator” în Setări)";
        if (SPECIAL_PLACE.containsKey(p.key)) return "Setări › Aplicații › Acces special › " + SPECIAL_PLACE.get(p.key) + " (nu apare pe pagina obișnuită de permisiuni)";
        if (access(p) == LISTED) return "Setări › Aplicații › aplicația › Permisiuni › cele trei puncte › Toate permisiunile, cu numele „să interogheze toate pachetele”. Nu are comutator: Android o dă la instalare";
        if ("alerts".equals(p.group)) return "Setări › Aplicații › aplicația › Notificări";
        return "Setări › Aplicații › aplicația › Permisiuni" + ("nearby".equals(p.group) ? " (Android o numește „Dispozitive din apropiere”)" : "");
    }

    // ------------------------------------------------------------------ 3.0.0: what an unusual permission is probably for

    /** Likely honest and dishonest uses, in plain words. A guess from the kind of permission, never a finding. */
    static String likelyUse(Perm p) {
        switch (p.group) {
            case "sms": return "completarea automată a codurilor primite prin SMS sau trimiterea de mesaje; o aplicație rea ar fura codurile de la bancă";
            case "contacts": return "găsirea prietenilor care au aceeași aplicație, invitații sau distribuire; poate și trimiterea agendei către firmă";
            case "calllog": return "recunoașterea apelurilor sau numărul afișat pe ceas; altfel, ca să afle cu cine vorbești";
            case "phone": return "oprirea sunetului când te sună cineva, apel direct către asistență sau recunoașterea telefonului pentru statistici și reclame";
            case "mic": return "mesaje vocale, căutare prin voce sau filmări cu sunet";
            case "camera": return "scanarea de coduri QR, poză de profil sau adăugarea de imagini";
            case "location": return "conținut sau reclame după zona în care ești, magazine apropiate, locul scris în poze";
            case "bglocation": return "alerte după locul în care ești; tot așa se poate face și o hartă a drumurilor tale";
            case "overlay": return "o bulă sau o fereastră plutitoare; o aplicație rea ar pune un ecran fals peste cel al băncii";
            case "install": return "actualizarea ei fără magazin sau deschiderea fișierelor APK; o aplicație rea ar aduce alte programe";
            case "sensors": return "numărarea pașilor sau comenzi prin mișcare";
            case "apps": return "verificarea aplicațiilor cu care lucrează (distribuire, plăți); uneori, un profil al tău pentru reclame";
            case "usage": return "statistici despre timpul petrecut în aplicații; uneori, ca să afle ce alte aplicații folosești";
            case "calendar": return "adăugarea de programări și mementouri";
            case "nearby": return "căști, boxe, televizor sau transfer de fișiere către un aparat din apropiere";
            case "settings": return "luminozitate, sonerie sau fundal schimbate din aplicație";
            case "a11y": return "comenzi automate sau citirea ecranului; o aplicație rea ar vedea tot ce scrii și ar apăsa în locul tău";
            case "notif": return "afișarea notificărilor în altă parte sau curățarea lor; o aplicație rea ar citi codurile din ele";
            case "admin": return "blocarea sau ștergerea telefonului la distanță; tot asta o face greu de dezinstalat";
            default: return "o funcție pe care numele aplicației nu o spune";
        }
    }

    private static final Map<String, String> INTERNET_USE = new HashMap<String, String>();
    static {
        INTERNET_USE.put("camera", "copie a pozelor în cloud, funcții AI (de obicei poza e prelucrată pe serverul firmei), șabloane și filtre descărcate, statistici");
        INTERNET_USE.put("wallpaper", "descărcarea imaginilor, reclame, statistici");
        INTERNET_USE.put("flashlight", "reclame și statistici: o lanternă nu are nevoie de internet ca să lumineze");
        INTERNET_USE.put("calculator", "cursuri valutare, reclame, statistici");
        INTERNET_USE.put("compass", "hartă, reclame, statistici");
        INTERNET_USE.put("clock", "vremea sau muzica de alarmă, reclame, statistici");
        INTERNET_USE.put("recorder", "copie în cloud sau transcrierea vocii pe un server, reclame, statistici");
        INTERNET_USE.put("scanner", "citirea textului pe un server, copie în cloud, reclame, statistici");
        INTERNET_USE.put("qr", "deschiderea paginii din cod, reclame, statistici");
        INTERNET_USE.put("files", "legătura cu un cloud sau cu calculatorul, reclame, statistici");
        INTERNET_USE.put("keyboard", "dicționare, teme, sugestii calculate pe un server; tot pe aici ar putea pleca ce scrii");
        INTERNET_USE.put("cleaner", "reclame și statistici");
        INTERNET_USE.put("launcher", "știri, vreme, căutare, reclame");
    }

    /** Display name for a group ("SMS", "contacte"…), used in one-line summaries. */
    public static String groupName(String g) {
        switch (g) {
            case "sms": return "SMS"; case "contacts": return "contacte"; case "calllog": return "jurnalul de apeluri";
            case "phone": return "telefon"; case "mic": return "microfon"; case "camera": return "cameră";
            case "location": return "locație"; case "bglocation": return "locație în fundal"; case "overlay": return "ferestre peste alte aplicații";
            case "install": return "instalare de aplicații"; case "sensors": return "senzori"; case "apps": return "lista aplicațiilor";
            case "usage": return "statistici de utilizare"; case "storage": return "fișiere"; case "calendar": return "calendar";
            case "accounts": return "conturi"; case "nearby": return "dispozitive din apropiere"; case "alerts": return "trimitere de notificări"; case "settings": return "setări";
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
        /** 3.0.0: Android version of the phone, and requested permissions that this Android does not have (so it can neither give nor refuse them). */
        public int sdk = 34;
        public final Set<String> unknown = new HashSet<String>();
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
            if (unusual != null) b.append("\n⚠ ").append(unusual).append("\nLa ce i-ar folosi, probabil: ").append(likelyUse(perm)).append(". E o presupunere după felul permisiunii, nu ceva văzut în aplicație.");
            b.append("\nUnde o găsești: ").append(place(perm)).append('.');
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
        /** 2.6.2: permissions that exist only for advertising (ad ID, Privacy Sandbox ad topics, install referrer). */
        public final List<String> adPermissions = new ArrayList<String>();
        /** 3.0.0 */
        public boolean internet;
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
        rep.internet = in.requested.contains(P + "INTERNET");
        boolean newMedia = in.sdk >= 33 && (in.requested.contains(P + "READ_MEDIA_IMAGES") || in.requested.contains(P + "READ_MEDIA_VIDEO") || in.requested.contains(P + "READ_MEDIA_AUDIO"));
        for (Perm p : CATALOG) {
            if (in.unknown.contains(p.key)) continue;
            // Android 13 split the old "files and photos" into photos, videos, sounds: the old one is always refused there and only confuses
            if (newMedia && p.key.equals(P + "READ_EXTERNAL_STORAGE")) continue;
            Row row = new Row(p);
            if (A11Y.equals(p.key)) { if (!in.hasA11y) continue; row.active = in.a11yOn; }
            else if (NOTIF.equals(p.key)) { if (!in.hasNotif) continue; row.active = in.notifOn; }
            else if (ADMIN.equals(p.key)) { if (!in.hasAdmin) continue; row.active = in.adminOn; }
            else { if (!in.requested.contains(p.key)) continue; row.granted = in.granted.contains(p.key); }
            boolean special = p.key.startsWith("special:");
            if (!in.installed) row.state = "cerută";
            else if (special) row.state = row.active ? "ACTIVĂ" : "oprită";
            else row.state = row.granted ? "permisă" : "nepermisă";
            if (in.installed && !row.granted && (p.key.equals(P + "READ_MEDIA_IMAGES") || p.key.equals(P + "READ_MEDIA_VIDEO")) && in.granted.contains(P + "READ_MEDIA_VISUAL_USER_SELECTED")) {
                row.granted = true; row.state = "doar cele alese de tine";
            }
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
        for (String p : in.requested) if (isAdPermission(p)) rep.adPermissions.add(p);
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
            case 7: byCategory = "productivity"; break;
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
        Line grade = privacyGradeLine(rep, tr);
        if (grade != null) out.add(grade);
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
            if (tr.dexFiles == 0)
                out.add(new Line(1, "❔", "Nu am putut citi codul aplicației, deci nu știu dacă are urmăritori.",
                    "Asta nu înseamnă că e ceva rău. La aplicațiile puse de producător, Android ține uneori codul în alt loc, unde Kira nu ajunge. Unele aplicații nu au deloc cod propriu (teme, pachete de limbă)."));
            else if (tr.found.isEmpty())
                out.add(new Line(0, "✓", tr.limited ? "Nu am găsit urmăritori cunoscuți în partea de cod citită." : "Nu am găsit urmăritori cunoscuți în cod."));
        }
        if (rep != null) {
            List<String> g = rep.unusualGroups();
            if (!g.isEmpty())
                out.add(new Line(rep.level >= 2 ? 2 : 1, "⚠", "Cere lucruri neobișnuite pentru " + rep.type.name + ": " + names(g, 4) + "."));
            else if (rep.type != null && !rep.rows.isEmpty())
                out.add(new Line(0, "✓", "Permisiunile se potrivesc cu " + rep.type.name
                    + ("categorie".equals(rep.typeSource) ? " (tip ghicit doar după categoria declarată de aplicație, poate fi greșit)" : "") + "."));
            String net = rep.internet && rep.type != null ? INTERNET_USE.get(rep.type.id) : null;
            if (net != null)
                out.add(new Line(0, "🌐", "Are acces la internet. La ce i-ar folosi, probabil: " + net + ".",
                    "E o presupunere după tipul aplicației (" + rep.type.name + "), nu ceva văzut în ea. Internetul se dă automat la instalare și Android nu te întreabă; pe unele telefoane îl poți opri din pagina aplicației, la date mobile și Wi-Fi."));
            if (!rep.adPermissions.isEmpty() && (tr == null || tr.found.isEmpty()))
                out.add(new Line(1, "🪪", "Cere permisiuni folosite doar pentru reclame (ID-ul de reclame al telefonului, subiecte de interes)."));
        }
        return out;
    }

    // ------------------------------------------------------------------ 2.6.2: privacy grade

    /**
     * 2.6.2 (Paidwork report, 20 Dec): an app with 14 ad networks came out "Pare în regulă, risc 0/100", which is true for
     * SECURITY (no malware) but misleading for PRIVACY. The security score stays honest; next to it Kira now gives a separate
     * privacy grade: 0 = bună, 1 = medie, 2 = slabă.
     */
    public static int privacyGrade(Report rep, TrackerDetector.Result tr) {
        int ads = 0, other = 0;
        if (tr != null) for (TrackerDetector.Tracker t : tr.found) { if (TrackerDetector.adLike(t.category)) ads++; else if (!"rapoarte de blocare".equals(t.category)) other++; }
        boolean adPerms = rep != null && !rep.adPermissions.isEmpty();
        int unusual = rep == null ? 0 : rep.level;
        if (ads >= 4 || unusual >= 2 || (ads >= 2 && unusual >= 1)) return 2;
        if (ads >= 1 || unusual >= 1 || other >= 3 || adPerms) return 1;
        return 0;
    }

    /** The first line of the simple view about privacy; null when nothing was checked. */
    static Line privacyGradeLine(Report rep, TrackerDetector.Result tr) {
        if (tr == null && rep == null) return null;
        int ads = 0;
        if (tr != null) for (TrackerDetector.Tracker t : tr.found) if (TrackerDetector.adLike(t.category)) ads++;
        int g = privacyGrade(rep, tr);
        StringBuilder why = new StringBuilder();
        if (ads > 0) why.append(count(ads, "firmă", "firme")).append(" de reclame sau profilare ").append(ads == 1 ? "primește" : "primesc").append(" date");
        if (rep != null && rep.level >= 1) { if (why.length() > 0) why.append("; "); why.append("cere permisiuni neobișnuite pentru tipul ei"); }
        if (rep != null && !rep.adPermissions.isEmpty() && ads == 0) { if (why.length() > 0) why.append("; "); why.append("folosește ID-ul de reclame"); }
        String head = g == 2 ? "Confidențialitate: slabă" : g == 1 ? "Confidențialitate: medie" : "Confidențialitate: bună";
        boolean unread = tr != null && tr.dexFiles == 0;
        if (g == 0 && unread) return null;                          // the code was not read: "good" would be a guess
        String text = why.length() == 0 ? head + " — nu am găsit urmăritori de reclame sau permisiuni neobișnuite." : head + " — " + why + ".";
        String detail = "Securitatea (malware, risc 0-100) și confidențialitatea sunt lucruri diferite. O aplicație poate fi fără malware "
            + "și totuși să trimită multe date despre tine la firme de reclame.\n"
            + "– bună: fără urmăritori de reclame și fără permisiuni neobișnuite\n"
            + "– medie: 1-3 firme de reclame, ID-ul de reclame sau o permisiune neobișnuită\n"
            + "– slabă: 4 sau mai multe firme de reclame, ori permisiuni nejustificate\n"
            + "Ce poți face: în Setări › Confidențialitate › Reclame șterge ID-ul de reclame; nu-i da permisiuni de care nu are nevoie.";
        return new Line(g, g == 2 ? "🔓" : g == 1 ? "🔒" : "🔐", text, detail);
    }

    static boolean isAdPermission(String p) {
        return p.equals("com.google.android.gms.permission.AD_ID") || p.startsWith("android.permission.ACCESS_ADSERVICES_")
            || p.equals("com.google.android.finsky.permission.BIND_GET_INSTALL_REFERRER_SERVICE");
    }

    // ------------------------------------------------------------------ 2.6.2: plain names for the full permission list (Pro)

    private static final Map<String, String> PLAIN = new HashMap<String, String>();
    static {
        String[][] a = {
            {"android.permission.INTERNET", "Internet"},
            {"android.permission.ACCESS_NETWORK_STATE", "Vede dacă ești conectat la internet"},
            {"android.permission.ACCESS_WIFI_STATE", "Vede rețeaua Wi-Fi"},
            {"android.permission.CHANGE_WIFI_STATE", "Pornește/oprește Wi-Fi"},
            {"android.permission.WAKE_LOCK", "Ține telefonul treaz cât lucrează"},
            {"android.permission.VIBRATE", "Vibrații"},
            {"android.permission.READ_MEDIA_VISUAL_USER_SELECTED", "Doar pozele și filmările alese de tine"},
            {"android.permission.FOREGROUND_SERVICE", "Rulează în prim-plan (cu notificare)"},
            {"android.permission.RECEIVE_BOOT_COMPLETED", "Pornește odată cu telefonul"},
            {"android.permission.USE_BIOMETRIC", "Amprentă / recunoaștere facială"},
            {"android.permission.USE_FINGERPRINT", "Amprentă (varianta veche)"},
            {"android.permission.USE_CREDENTIALS", "Folosește conturile de pe telefon"},
            {"android.permission.CREDENTIAL_MANAGER_SET_ORIGIN", "Manager de parole/chei (conectare)"},
            {"android.permission.SCHEDULE_EXACT_ALARM", "Alarme la oră exactă"},
            {"android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS", "Cere să nu fie oprită pentru baterie"},
            {"android.permission.NFC", "NFC"},
            {"android.permission.BLUETOOTH", "Bluetooth"},
            {"android.permission.ACCESS_ADSERVICES_AD_ID", "ID-ul de reclame (Android)"},
            {"android.permission.ACCESS_ADSERVICES_ATTRIBUTION", "Măsurare reclame (de unde ai venit)"},
            {"android.permission.ACCESS_ADSERVICES_TOPICS", "Subiectele tale de interes, pentru reclame"},
            {"com.google.android.gms.permission.AD_ID", "ID-ul de reclame (Google)"},
            {"com.google.android.finsky.permission.BIND_GET_INSTALL_REFERRER_SERVICE", "Află din ce reclamă/link ai instalat-o"},
            {"com.google.android.c2dm.permission.RECEIVE", "Primește notificări push (Google)"},
            {"com.google.android.providers.gsf.permission.READ_GSERVICES", "Citește setări ale serviciilor Google"},
            {"com.android.vending.CHECK_LICENSE", "Verifică licența în Magazin Play"},
            {"com.android.vending.BILLING", "Cumpărături în aplicație"},
            {"com.google.android.gms.permission.ACTIVITY_RECOGNITION", "Activitate fizică (Google)"},
        };
        for (String[] e : a) PLAIN.put(e[0], e[1]);
    }

    /**
     * Plain name for any permission: the sensitive catalogue first, then common normal ones, then "internă" for the app's own
     * permissions (package.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION…), else null.
     */
    public static String plainName(String permission, String packageName) {
        Perm p = perm(permission);
        if (p != null) return p.name;
        String n = PLAIN.get(permission);
        if (n != null) return n;
        if (permission.endsWith(".ATTEST") || permission.endsWith("permission.ATTEST")) return "Atestare (verifică că aplicația și telefonul sunt originale)";
        if (packageName != null && !packageName.isEmpty() && permission.startsWith(packageName + ".")) return "Internă, a aplicației (nu dă acces la date)";
        if (permission.endsWith("DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION")) return "Internă, a aplicației (nu dă acces la date)";
        return null;
    }

    /** Order of the full Pro list: 0 = sensitive, 1 = advertising, 2 = known normal, 3 = unknown. */
    public static int listRank(String permission, String packageName) {
        Perm p = perm(permission);
        if (p != null) return "alerts".equals(p.group) ? 2 : 0;
        if (isAdPermission(permission)) return 1;
        return plainName(permission, packageName) != null ? 2 : 3;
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
        "install", "sensors", "apps", "storage", "calendar", "accounts", "nearby", "a11y", "notif", "admin", "usage", "settings", "alerts");
}
