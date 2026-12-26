package com.kira.mobile;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.drawable.Drawable;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.provider.Settings;
import android.text.Editable;
import android.text.TextWatcher;
import android.text.format.DateFormat;
import android.view.Gravity;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.text.Collator;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 2.8.0: every page of Kira. One page = one subject: its state first, then the button that matters, then short rows.
 * Long explanations are not on the page: they open from the "i" button ({@link #info}).
 */
final class Pages {
    private final MainActivity a;
    private final Ui ui;
    private LinearLayout col;

    /** Installed apps (name + package), loaded once in the background and refreshed when the page opens again. */
    private static final class App { String label, pkg; long updated; }
    private List<App> apps;
    private long appsAt;
    private boolean appsLoading;
    private final Map<String, Drawable> icons = new HashMap<String, Drawable>();
    private final Set<String> iconsAsked = new HashSet<String>();
    private int listLimit = 60;
    private Object listOf;

    /** A page with a list of findings. */
    static final class Listing {
        final String title; final List<Verdict> list;
        Listing(String title, List<Verdict> list) { this.title = title; this.list = list; }
    }

    Pages(MainActivity a, Ui ui) { this.a = a; this.ui = ui; }

    // ------------------------------------------------------------------ the texts behind "i"

    String[] info(String id) {
        switch (id) {
            case "home": return t("Kira", "Scanarea aplicațiilor, fișierelor și linkurilor se face pe telefon. Kira nu are cont, reclame sau statistici.",
                "Sănătate: cât de bine e protejat telefonul. Confidențialitate: câte aplicații au acces larg la datele tale.",
                "Internetul e folosit doar pentru ce pornești tu în Setări. Ce s-a trimis vezi în Setări › Confidențialitate și internet.");
            case "scan": return t("În timpul scanării", "Poți ieși din Kira. Scanarea continuă și vezi progresul în notificare.");
            case "apps": case "applist": return t("Aplicații", "Kira verifică semnăturile de malware (amprentă, certificat, nume), codul periculos și combinațiile de permisiuni tipice troienilor bancari, aplicațiilor spion și ransomware.",
                "„De urmărit” nu înseamnă virus. Înseamnă că merită să te uiți.", "„Curată” înseamnă că la ultima scanare nu s-a găsit nimic cunoscut sau suspect.",
                "Scanarea continuă și dacă ieși din Kira.");
            case "list": return t("Ce înseamnă culorile?", "Roșu: periculos sau suspect. Galben: de urmărit, un semn slab care merită văzut.", "Apasă pe un rând pentru explicație și pentru ce poți face.");
            case "verdict": case "why": case "tech": return t("Ce înseamnă rezultatul?", "„De urmărit” sau „Atenție” înseamnă ceva neobișnuit. Nu e dovedit că e periculos.",
                "„Suspect” înseamnă mai multe semne rele împreună. „Malware confirmat” înseamnă potrivire exactă cu un virus cunoscut.",
                "La aplicații, „Am încredere în ea” o ignoră cât timp semnătura ei rămâne aceeași.",
                "Raport Pro este gratuit și conține toate detaliile tehnice.");
            case "perms": return t("Permisiuni", "Cele permise sunt primele. Apasă pe una ca să vezi la ce folosește.", "„Permisiuni obișnuite” sunt cele din pagina aplicației în Android. „Acces special” se dă din alte ecrane, scrise la fiecare.",
                "„La ce i-ar folosi, probabil” este o presupunere după felul permisiunii, nu ceva văzut în aplicație. Le poți retrage din setările Android.");
            case "proreport": case "pro": return t("Kira Pro", "Este gratuit, ca toată aplicația. Arată detaliile tehnice peste tot: permisiuni față de tipul aplicației, urmăritori, rețea, scorul modelului AI, amprente și certificat.",
                "Accesul la datele de utilizare spune cât a trimis fiecare aplicație. Kira citește doar numerele pe care Android le ține oricum. Merge și cu NordVPN pornit.",
                "Jurnalul de domenii merge doar cu filtrul web Kira pornit, pe Android 10 sau mai nou, și se păstrează 7 zile, doar pe telefon.");
            case "track": return t("Cine îmi urmărește datele?", "Kira caută în codul aplicațiilor firme de reclame și de analiză, plus permisiuni neobișnuite pentru tipul lor. Prima dată durează câteva minute.",
                NetworkUsage.hasAccess(a) ? "Arată și câte date a trimis fiecare aplicație." : "Cu accesul la datele de utilizare (Setări › Kira Pro) arată și cât trimite fiecare aplicație.");
            case "system": return t("Ce caută Kira aici?", "Programe periculoase puse din fabrică, de exemplu Keenadu sau Triada: aplicațiile preinstalate, bibliotecile de sistem și serverele lor de comandă. Plus starea telefonului: actualizări, bootloader, root.",
                "Nu are nevoie de root. Kira nu le poate șterge din sistem, dar îți arată pașii pentru dezactivare.");
            case "access": return t("Ce este Accesibilitatea?", "Un acces pentru persoanele cu dizabilități: aplicația vede tot ce e pe ecran și poate apăsa în locul tău. Aproape toți troienii bancari îl cer.",
                "Accesul la notificări lasă aplicația să citească mesajele și codurile primite.", "Normal: cititoare de ecran, administratoare de parole, aplicații pentru ceas. Dacă nu știi de ce o aplicație are accesul, oprește-l.");
            case "certs": return t("Ce este un certificat adăugat?", "Certificatele spun telefonului ce site-uri criptate sunt adevărate. Cel care pune un certificat al lui poate, din rețea sau printr-un VPN, să citească ce scrii în browser și în unele aplicații.",
                "Normal: telefon de serviciu sau de școală, blocare de reclame (AdGuard), aplicații pentru programatori.", "Majoritatea aplicațiilor de bancă nu acceptă astfel de certificate, dar browserul le acceptă.");
            case "help": return t("De unde sunt pașii?", "Sunt pașii recomandați de obicei de bănci și de DNSC, scriși pe scurt. Pagina e în telefon și merge fără internet.",
                "Kira nu sună și nu trimite nimic. Butoanele deschid doar setările sau pregătesc numărul 1911 în aplicația Telefon.");
            case "files": return t("Fișiere", "Kira citește fișierele doar pe telefon. Pentru Download și toată memoria, Android cere „Acces la toate fișierele”.",
                "Fișierele noi din descărcări, WhatsApp și Telegram sunt verificate singure, dacă protecția automată e pornită.");
            case "usb": case "usbreport": return t("Stickuri și carduri", "Când conectezi un stick sau un card, Kira îl verifică. Doar citește, nu schimbă nimic pe el.",
                "După ce îl scoți, raportul rămâne doar aici și nu mai apare ca alertă. Îl poți șterge.",
                "Un card de instalare (Fedora, Ubuntu…) are multe programe de sistem. Sunt normale și Kira le numără separat.",
                "Stickurile NTFS de obicei nu pot fi citite de Android. Kira nu poate împiedica alte aplicații să deschidă fișierele înainte de final. Dacă scoți stickul prea devreme, raportul e parțial.");
            case "quar": case "quarfile": return t("Carantină", "Fișierele de aici sunt izolate în spațiul privat al Kirei. Nu pot fi deschise sau instalate.", "Restaurează doar dacă ești sigur că fișierul e bun.");
            case "links": case "how": return t("Verificare din alte aplicații", "1. Ține apăsat pe mesaj și selectează textul.", "2. Alege „Verifică cu Kira”, uneori sub cele trei puncte. Merge și „Distribuie”, apoi Kira.",
                "Cod QR: fă-i o captură de ecran sau o poză, apoi alege „Verifică un cod QR dintr-o poză” ori trimite poza prin „Distribuie”. Kira citește codul doar în memorie: nu salvează poza sau linkul și nu deschide ori descarcă nimic din el. Doar îți arată ce conține.",
                "Mesajul nu este salvat. Kira nu îți citește singură SMS-urile: dacă ar cere acces la ele, Play Protect ar putea bloca instalarea aplicației.");
            case "linkres": return t("Rezultat", "Kira nu poate dovedi că un mesaj e sigur. Spune doar ce semne a găsit.", "Apasă pe un rezultat pentru detalii.");
            case "prot": return t("Protecție automată", "Totul rulează pe telefon, în fundal. Android cere o notificare mică permanentă cât timp e pornită.",
                "Malware confirmat înseamnă potrivire exactă cu un virus cunoscut. Fișierele merg în carantină, iar site-urile pe lista filtrului web. Fișierele doar suspecte nu sunt mutate singure: acolo decizi tu.",
                "La aplicații, Kira îți cere dezinstalarea. Android nu o lasă să șteargă singură.",
                "Accesibilitatea și notificările lasă o aplicație să vadă parole și coduri de la bancă. De aceea Kira te poate anunța când le primește o aplicație din afara magazinului.");
            case "blocked": return t("Site-uri blocate", "Kira adaugă aici site-urile periculoase găsite. Blocarea merge doar cu filtrul web pornit.");
            case "filter": return t("Înainte să-l pornești", "Filtrul merge ca un VPN local: doar numele site-urilor trec prin Kira și sunt căutate în listele de pe telefon. Nimic nu e salvat.",
                "Android permite un singur VPN. Dacă folosești NordVPN, filtrul Kira îl oprește, și invers.",
                "Dacă rețeaua nu îi mai răspunde lui Kira, filtrul se oprește singur, ca să nu rămâi fără internet, și îți spune de ce.",
                "Setarea Android „DNS privat” trebuie să fie Oprit sau Automat. Browserele cu DNS securizat propriu ocolesc filtrul.",
                "Site-urile deja deschise pot rămâne accesibile câteva minute.");
            case "scanset": return t("Scanarea aplicațiilor", "Aplicațiile de sistem fac scanarea mai lentă.", "Aplicațiile de încredere sunt ignorate la scanare cât timp semnătura lor rămâne aceeași.");
            case "sig": return t("Actualizare semnături", "Kira descarcă liste întregi cu site-uri periculoase și viruși cunoscuți. Nu trimite nimic despre telefonul tău.",
                "Cheia abuse.ch este gratuită și opțională. Aduce semnături noi de la MalwareBazaar, URLhaus și ThreatFox.",
                "Importul din fișier: un text cu un SHA-256 sau un domeniu pe fiecare linie. Poate fi și .gz.", "Fără actualizare, Kira merge cu lista din aplicație.");
            case "lists": return t("Ce conțin listele", "Numerele sunt cele de acum, din telefon. Adulți și jocuri de noroc sunt folosite doar de filtrul web, dacă le pornești.");
            case "pack": case "keys": return t("Ce este un pachet .kpack?", "Reguli și liste noi, fără să instalezi altă versiune de Kira.",
                "Kira îl instalează doar dacă semnătura digitală e corectă și fiecare fișier se potrivește. Versiunea dinainte rămâne ca rezervă.",
                "Nu instala pachete primite de la alții. Un pachet se instalează doar dacă e semnat cu o cheie de încredere.");
            case "sb": return t("Google Safe Browsing", "Linkul nu este trimis. Pleacă doar 4 octeți din amprenta lui, comuni pentru mii de site-uri. Google vede adresa ta IP.", "Cheia este gratuită, din Google Cloud.");
            case "vt": return t("VirusTotal", "Întreabă peste 70 de antivirusuri despre amprenta unui fișier. Fișierul nu este trimis niciodată.", "Butonul apare în detaliile unui fișier sau ale unei aplicații.");
            case "priv": return t(("Ce pleacă din telefon?\n\n" + MainActivity.PRIVACY_TEXT).split("\n\n"));
            case "log": return t("Jurnalul conexiunilor", "Fiecare conexiune făcută de Kira e notată aici: ora, site-ul, motivul și ce s-a trimis. Jurnalul rămâne pe telefon.");
            case "hist": case "text": return t("Istoric", "Scanările, detecțiile, fișierele verificate automat și acțiunile tale. Linkurile verificate nu se salvează.");
            case "look": return t("Ecranul Acasă", "Simplu arată starea telefonului și ce cere atenția ta. Panou arată șase butoane mari, fiecare cu starea lui.");
            case "about": return t("Bine de știut", "Niciun antivirus nu poate garanta 100%. „Curat” înseamnă că nu s-a găsit nimic cunoscut sau suspect.",
                "La mesaje, Kira spune „Nu am găsit semne clare”, pentru că un text nu poate fi dovedit sigur.");
            case "health": return t("Scorul de sănătate", "Pornește de la 100 și scade pentru fiecare problemă de mai jos. Apasă pe un rând ca să o rezolvi.");
            case "privacy": return t("Scorul de confidențialitate", "Acces larg la date nu înseamnă periculos. Apasă pe o aplicație și retrage ce nu are nevoie.");
            default: return t("Setări", "Fiecare buton deschide pagina lui. Explicațiile sunt sub butonul i din pagina respectivă.");
        }
    }

    private static String[] t(String... s) { return s; }

    // ------------------------------------------------------------------ building

    /** Fills the page and returns its title. */
    String build(String id, Object arg, LinearLayout into) {
        col = into;
        if (listOf != arg || arg == null && !"hist".equals(id)) { listOf = arg; listLimit = 60; }
        switch (id) {
            case "home": return home();
            case "scan": return scan((ScanEngine.Job) arg);
            case "apps": return appsPage();
            case "applist": return appList();
            case "list": return listing((Listing) arg);
            case "verdict": return verdict((MainActivity.Target) arg);
            case "perms": return perms((MainActivity.Target) arg);
            case "why": return why((Verdict) arg);
            case "tech": return tech((Verdict) arg);
            case "proreport": return proReport((String[]) arg);
            case "track": return track();
            case "system": return system();
            case "access": return access();
            case "certs": return certs();
            case "help": return help();
            case "files": return files();
            case "usb": return usb();
            case "usbreport": return usbReport((String) arg);
            case "quar": return quarantine();
            case "quarfile": return quarantineFile((Quarantine.Item) arg);
            case "links": return links();
            case "linkres": return linkResults();
            case "prot": return protection();
            case "blocked": return blocked();
            case "filter": return filter();
            case "scanset": return scanSettings();
            case "sig": return signatures();
            case "lists": return lists();
            case "pack": return pack();
            case "keys": return keys();
            case "sb": return safeBrowsing();
            case "vt": return virusTotal();
            case "priv": return privacySettings();
            case "log": return log();
            case "hist": return history();
            case "text": return text((String[]) arg);
            case "pro": return pro();
            case "look": return look();
            case "how": return how();
            case "about": return about();
            case "health": return health();
            case "privacy": return privacy();
            default: return settings();
        }
    }

    private SharedPreferences prefs() { return Prefs.of(a); }
    private Runnable go(String id) { return () -> a.open(id); }
    private void add(View v) { if (v != null) col.addView(v); }
    private void primary(String s, Runnable r) { add(ui.button(s, true, v -> r.run())); }
    private void second(String s, Runnable r) { add(ui.button(s, false, v -> r.run())); }
    private Ui.Row nav(int icon, String title, String page) { return ui.row(title).icon(icon).open(go(page)); }
    private Ui.Row pref(String key, boolean on, String title, String sub) {
        return ui.row(title).sub(sub).toggle(on, (s, now) -> prefs().edit().putBoolean(key, now).apply());
    }

    /** Text field with its name above; what is typed survives a redraw of the page. */
    private EditText field(final String key, String name, String hint, String saved, boolean secret) {
        if (name != null) { TextView l = ui.text(name, 14, Ui.MUTED); l.setPadding(ui.dp(4), 0, ui.dp(4), ui.dp(6)); add(l); }
        final EditText e = ui.input(hint, "message".equals(key), secret);
        e.setTag("field_" + key);
        String d = a.drafts.get(key);
        e.setText(d != null ? d : saved);
        if (name != null) e.setContentDescription(name);
        e.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int st, int c, int af) {}
            @Override public void onTextChanged(CharSequence s, int st, int b, int c) {}
            @Override public void afterTextChanged(Editable s) { a.drafts.put(key, s.toString()); }
        });
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(0, 0, 0, ui.dp(12));
        e.setLayoutParams(lp);
        add(e);
        return e;
    }

    /** "1 amenințare", "3 amenințări", "20 de amenințări". */
    static String num(long n, String one, String many) {
        long r = n % 100;
        return n == 1 ? "1 " + one : String.format(Locale.GERMANY, "%,d", n) + (n != 0 && (r == 0 || r >= 20) ? " de " : " ") + many;
    }

    /** "azi, 18:20", "ieri, 09:02", "17.12.2026, 20:03" */
    static String when(long time) {
        if (time <= 0) return "niciodată";
        Calendar c = Calendar.getInstance(), now = Calendar.getInstance();
        c.setTimeInMillis(time);
        String h = String.valueOf(DateFormat.format("HH:mm", time));
        if (sameDay(c, now)) return "azi, " + h;
        now.add(Calendar.DAY_OF_YEAR, -1);
        if (sameDay(c, now)) return "ieri, " + h;
        return DateFormat.format("dd.MM.yyyy", time) + ", " + h;
    }

    private static boolean sameDay(Calendar x, Calendar y) { return x.get(Calendar.YEAR) == y.get(Calendar.YEAR) && x.get(Calendar.DAY_OF_YEAR) == y.get(Calendar.DAY_OF_YEAR); }

    private static List<Verdict> only(List<Verdict> l, boolean threats) {
        List<Verdict> out = new ArrayList<Verdict>();
        for (Verdict v : l) if (threats ? v.isThreat() : !v.isThreat() && v.level != Verdict.Level.CLEAN) out.add(v);
        Collections.sort(out, (x, y) -> x.level != y.level && threats ? y.level.ordinal() - x.level.ordinal() : y.riskScore - x.riskScore);
        return out;
    }

    // ------------------------------------------------------------------ Acasă

    private String home() {
        List<Verdict> threats = FindingsStore.threats(a);
        long last = prefs().getLong("last_scan", 0);
        boolean first = last == 0, bad = !threats.isEmpty();
        String head = bad ? "Atenție: " + num(threats.size(), "amenințare", "amenințări") : first ? "Fă prima scanare" : "Telefonul este protejat";
        String when = first ? "Nicio scanare completă încă" : "Ultima scanare: " + when(last);
        int color = bad ? Ui.RED : first ? Ui.MUTED : 0xFF34C77B;
        a.loadPrivacy();
        if ("panel".equals(prefs().getString("home_look", "simple"))) homePanel(head, when, color, !bad && !first, threats);
        else homeSimple(head, when, color, !bad && !first, threats);
        return "Kira";
    }

    private void scanButton() {
        if (ScanEngine.APPS.running) primary("Se scanează… vezi progresul", () -> a.openScan(ScanEngine.APPS));
        else primary("Scanează telefonul", a::scanApps);
    }

    private void homeSimple(String head, String when, int color, boolean ok, List<Verdict> threats) {
        LinearLayout h = ui.column();
        h.setGravity(Gravity.CENTER_HORIZONTAL);
        h.setPadding(0, ui.dp(8), 0, ui.dp(20));
        h.addView(ui.shield(color, ok, true, 108));
        TextView t = ui.title(head); t.setTextSize(25); t.setGravity(Gravity.CENTER); t.setPadding(0, ui.dp(12), 0, ui.dp(4));
        h.addView(t);
        TextView w = ui.text(when, 15, Ui.MUTED); w.setGravity(Gravity.CENTER);
        h.addView(w);
        add(h);
        scanButton();

        List<Ui.Row> att = attention(threats);
        add(ui.label("Cere atenția ta"));
        if (att.isEmpty()) att.add(ui.row("Nimic de făcut acum").icon(R.drawable.ic_k_check, Ui.GREEN));
        add(ui.group(att));

        add(ui.label("Pe scurt"));
        int health = HealthScore.compute(a).score;
        add(ui.group(nav(R.drawable.ic_k_heart, "Sănătate", "health").value(String.valueOf(health), Ui.scoreColor(health)),
            privacyRow(), nav(R.drawable.ic_k_clock, "Istoric", "hist"), nav(R.drawable.ic_k_warn, "Am fost păcălit, ce fac?", "help")));
    }

    private Ui.Row privacyRow() {
        Ui.Row r = nav(R.drawable.ic_k_eye, "Confidențialitate", "privacy");
        return a.privacy == null ? r.value("…") : r.value(String.valueOf(a.privacy.score), Ui.scoreColor(a.privacy.score));
    }

    /** What the user should look at, the worst first. */
    private List<Ui.Row> attention(List<Verdict> threats) {
        List<Ui.Row> l = new ArrayList<Ui.Row>();
        if (!threats.isEmpty()) l.add(ui.row(num(threats.size(), "amenințare", "amenințări")).sub("Vezi ce ai de făcut").icon(R.drawable.ic_k_warn, Ui.RED)
            .open(() -> a.open("list", new Listing("Amenințări", only(FindingsStore.threats(a), true)))));
        int na = only(FindingsStore.load(a, "app"), false).size(), nf = only(FindingsStore.load(a, "file"), false).size(), ns = only(FindingsStore.load(a, "system"), false).size();
        if (na > 0) l.add(ui.row(num(na, "aplicație", "aplicații") + " de urmărit").icon(R.drawable.ic_k_warn, Ui.AMBER).open(() -> a.show("apps")));
        if (nf > 0) l.add(ui.row(num(nf, "fișier", "fișiere") + " de urmărit").icon(R.drawable.ic_k_file, Ui.AMBER).open(() -> a.show("files")));
        if (ns > 0) l.add(nav(R.drawable.ic_k_phone, "Sistemul telefonului: de urmărit", "system").icon(R.drawable.ic_k_phone, Ui.AMBER));
        int cas = PhoneCheck.strange(a);
        if (cas > 0) l.add(nav(R.drawable.ic_k_lock, cas == 1 ? "Un certificat necunoscut în telefon" : num(cas, "certificat necunoscut", "certificate necunoscute") + " în telefon", "certs").sub("Poate permite citirea traficului").icon(R.drawable.ic_k_lock, Ui.AMBER));
        long db = dbTime();
        if (db > 0 && System.currentTimeMillis() - db > 30L * 24 * 3600 * 1000) l.add(ui.row("Semnăturile sunt vechi").icon(R.drawable.ic_k_down, Ui.AMBER).open(go("sig")));
        // with another VPN on (NordVPN…) Android cannot run Kira's filter too: no point in asking for it
        if (!WebFilterVpn.isRunning() && !otherVpn()) l.add(ui.row("Filtrul web este oprit").icon(R.drawable.ic_k_web, Ui.AMBER).open(go("filter")));
        return l;
    }

    private boolean otherVpn() {
        try {
            ConnectivityManager cm = a.getSystemService(ConnectivityManager.class);
            Network n = cm == null ? null : cm.getActiveNetwork();
            NetworkCapabilities c = n == null ? null : cm.getNetworkCapabilities(n);
            return c != null && c.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
        } catch (Exception e) { return false; }
    }

    private void homePanel(String head, String when, int color, boolean ok, List<Verdict> threats) {
        LinearLayout h = ui.row();
        h.setBackground(ui.shape(ok ? 0xFF12251C : Ui.CARD, 18));
        h.setPadding(ui.dp(16), ui.dp(16), ui.dp(16), ui.dp(16));
        h.addView(ui.shield(color, ok, false, 44));
        LinearLayout x = ui.column(); x.setPadding(ui.dp(14), 0, 0, 0);
        TextView t = ui.title(head); t.setTextSize(19);
        x.addView(t); x.addView(ui.text(when, 14, ok ? 0xFFB4C9BE : Ui.MUTED));
        h.addView(x, new LinearLayout.LayoutParams(0, -2, 1f));
        if (!threats.isEmpty()) h.setOnClickListener(v -> a.open("list", new Listing("Amenințări", only(FindingsStore.threats(a), true))));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2); lp.setMargins(0, 0, 0, ui.dp(12));
        add(h); h.setLayoutParams(lp);
        scanButton();
        int health = HealthScore.compute(a).score, na = only(FindingsStore.load(a, "app"), false).size(), bad = only(FindingsStore.load(a, "app"), true).size();
        boolean filter = WebFilterVpn.isRunning(), guard = GuardService.guardWanted(a);
        int ps = a.privacy == null ? -1 : a.privacy.score;
        List<History.Entry> hist = History.list(a, 1);
        tiles(ui.tile(R.drawable.ic_k_heart, "Sănătate", health + " din 100", Ui.scoreColor(health), go("health")),
            ui.tile(R.drawable.ic_k_eye, "Confidențialitate", ps < 0 ? "Se calculează…" : ps + " din 100", ps < 0 ? Ui.MUTED : Ui.scoreColor(ps), go("privacy")));
        tiles(ui.tile(R.drawable.ic_k_web, "Filtru web", filter ? "Pornit" : "Oprit", filter ? Ui.GREEN : Ui.AMBER, go("filter")),
            ui.tile(R.drawable.ic_nav_apps, "Aplicații", bad > 0 ? num(bad, "amenințare", "amenințări") : na == 0 ? "Nimic de urmărit" : na + " de urmărit", bad > 0 ? Ui.RED : na == 0 ? Ui.GREEN : Ui.AMBER, () -> a.show("apps")));
        tiles(ui.tile(R.drawable.ic_k_shield, "Protecție automată", guard ? "Pornită" : "Oprită", guard ? Ui.GREEN : Ui.AMBER, go("prot")),
            ui.tile(R.drawable.ic_k_clock, "Istoric", hist.isEmpty() ? "Nimic încă" : "Ultima: " + when(hist.get(0).time), Ui.MUTED, go("hist")));
        int cas = PhoneCheck.strange(a);
        add(ui.group(cas == 0 ? null : nav(R.drawable.ic_k_lock, cas == 1 ? "Un certificat necunoscut în telefon" : num(cas, "certificat necunoscut", "certificate necunoscute") + " în telefon", "certs").icon(R.drawable.ic_k_lock, Ui.AMBER),
            nav(R.drawable.ic_k_warn, "Am fost păcălit, ce fac?", "help")));
    }

    private void tiles(View l, View r) {
        LinearLayout row = ui.row();
        row.setBaselineAligned(false);
        LinearLayout.LayoutParams p1 = new LinearLayout.LayoutParams(0, -1, 1f), p2 = new LinearLayout.LayoutParams(0, -1, 1f);
        p1.setMargins(0, 0, ui.dp(5), ui.dp(10)); p2.setMargins(ui.dp(5), 0, 0, ui.dp(10));
        row.addView(l, p1); row.addView(r, p2);
        add(row);
    }

    private String health() {
        HealthScore h = HealthScore.compute(a);
        add(ui.state(h.score + " din 100", Ui.scoreColor(h.score), h.score == 100 ? "Totul arată bine." : "Ce scade scorul este mai jos."));
        List<Ui.Row> rows = new ArrayList<Ui.Row>();
        for (String line : h.lines) {
            String s = line.trim(), pts = null;
            if (s.startsWith("−")) { int sp = s.indexOf(' '); pts = s.substring(0, sp); s = s.substring(sp).trim(); }
            else if (s.startsWith("✓")) continue;
            else if (s.startsWith("ℹ")) s = "Sistemul telefonului nu a fost verificat încă";
            String l = s.toLowerCase(Locale.ROOT);
            Ui.Row r = ui.row(s).value(pts, Ui.AMBER);
            if (l.startsWith("filtrul web")) r.open(go("filter"));
            else if (l.contains("semnături")) r.open(go("sig"));
            else if (l.contains("scanare")) r.open(() -> a.show("apps"));
            else if (l.contains("certificat")) r.open(go("certs"));
            else if (l.contains("ameninț") || l.contains("suspect")) r.open(() -> a.open("list", new Listing("Amenințări", only(FindingsStore.threats(a), true))));
            else if (l.contains("de urmărit")) r.open(() -> a.open("list", new Listing("De urmărit", only(FindingsStore.all(a), false))));
            else r.open(go("system"));
            rows.add(r);
        }
        if (!rows.isEmpty()) add(ui.group(rows));
        return "Sănătatea telefonului";
    }

    private String privacy() {
        a.loadPrivacy();
        PrivacyAudit.Result r = a.privacy;
        if (r == null) { add(ui.state("Se calculează…", Ui.TEXT, null)); add(ui.bar(0, 0)); }
        else {
            add(ui.state(r.score + " din 100", Ui.scoreColor(r.score), r.heavy.isEmpty() ? "Nicio aplicație nu are acces larg la datele tale."
                : num(r.heavy.size(), "aplicație are", "aplicații au") + " acces larg la datele tale."));
            List<PrivacyAudit.AppData> l = r.heavy.isEmpty() ? r.all : r.heavy;
            if (!l.isEmpty()) {
                add(ui.label(r.heavy.isEmpty() ? "Aplicații cu acces la date" : "Acces larg"));
                List<Ui.Row> rows = new ArrayList<Ui.Row>();
                for (PrivacyAudit.AppData d : l) rows.add(ui.row(d.label).app(icon(d.pkg), !r.heavy.isEmpty()).sub(join(d.data)).open(() -> a.openApp(null, d.pkg, d.label)));
                add(ui.group(rows));
            }
        }
        add(ui.group(nav(R.drawable.ic_k_eye, "Cine îmi urmărește datele?", "track")));
        return "Confidențialitate";
    }

    static String join(List<String> l) { StringBuilder b = new StringBuilder(); for (String x : l) { if (b.length() > 0) b.append(", "); b.append(x); } return b.toString(); }

    // ------------------------------------------------------------------ a running scan

    private String scan(ScanEngine.Job job) {
        if (!job.running) {
            String sum = job.summary == null ? "Scanarea s-a încheiat." : job.summary;
            boolean stopped = job.cancel || job.removed, bad = !only(job.snapshot(), true).isEmpty();
            add(ui.state(stopped ? "Scanare oprită" : bad ? "Am găsit probleme" : "Gata", stopped ? Ui.AMBER : bad ? Ui.RED : Ui.GREEN,
                sum.replaceFirst("^(Gata|Oprită)\\. ", "").replaceFirst("^Oprită \\(analiză parțială\\)\\. ", "").replaceFirst("^Gata: ", "")));
            primary("Vezi rezultatele", () -> {
                if (job == ScanEngine.APPS) a.show("apps");
                else if (job == ScanEngine.FILES) a.show("files");
                else { List<UsbReports.Report> l = UsbReports.list(a); if (l.isEmpty()) a.replace("usb", null); else a.replace("usbreport", l.get(0).id); }
            });
            return stopped ? "Oprită" : "Scanare terminată";
        }
        LinearLayout s = ui.state(" ", Ui.TEXT, "Poți ieși din aplicație. Kira te anunță în notificare.");
        a.counter = (TextView) s.getChildAt(0);
        add(s);
        a.progress = ui.bar(0, job == ScanEngine.APPS ? Math.max(1, job.total) : 0);
        add(a.progress);
        a.status = ui.note(""); a.status.setMaxLines(2); a.status.setMinLines(2);
        add(a.status);
        second("Oprește scanarea", () -> { ScanEngine.cancel(job); a.toast("Se oprește…"); });
        scanProgress(job);
        return "Se scanează";
    }

    void scanProgress(ScanEngine.Job job) {
        if (a.counter == null || a.status == null) return;
        boolean apps = job == ScanEngine.APPS && job.total > 0;
        a.counter.setText(apps ? job.done + " din " + job.total : job == ScanEngine.APPS ? "Se pregătește…" : num(job.done, "fișier", "fișiere"));
        if (apps && a.progress != null) { a.progress.setMax(job.total); a.progress.setProgress(job.done); }
        String p = job.progress; int dot = p.lastIndexOf(" · ");
        a.status.setText(dot >= 0 ? p.substring(dot + 3) : p);
    }

    // ------------------------------------------------------------------ Aplicații

    private String appsPage() {
        ScanEngine.Job job = ScanEngine.APPS;
        long last = prefs().getLong("last_scan", 0);
        List<Verdict> found = job.running ? job.snapshot() : FindingsStore.load(a, "app");
        List<Verdict> bad = only(found, true), watch = only(found, false);
        if (job.running) primary("Se scanează… vezi progresul", () -> a.openScan(job));
        else primary("Scanează aplicațiile", a::scanApps);
        if (!job.running) add(ui.note(last == 0 ? "Nicio scanare completă încă." : num(prefs().getInt("last_scan_count", found.size()), "aplicație verificată", "aplicații verificate") + " " + when(last)
            + " · " + (bad.isEmpty() ? "nicio amenințare" : num(bad.size(), "amenințare", "amenințări"))));
        findings("Amenințări", bad, 10);
        findings("De urmărit", watch, 5);
        add(ui.label("Verificări speciale"));
        add(ui.group(nav(R.drawable.ic_k_eye, "Cine îmi urmărește datele?", "track"), nav(R.drawable.ic_k_phone, "Sistemul telefonului", "system")));
        add(ui.label("Toate aplicațiile"));
        appSearch(4, true);
        return "Aplicații";
    }

    /** A titled group with the first findings and, when there are more, a button for the whole list. */
    private void findings(String title, List<Verdict> l, int max) {
        if (l.isEmpty()) return;
        add(ui.label(title + " (" + l.size() + ")"));
        List<Ui.Row> rows = new ArrayList<Ui.Row>();
        for (int i = 0; i < l.size() && i < max; i++) rows.add(finding(l.get(i)));
        add(ui.group(rows));
        if (l.size() > max) second("Arată toate (" + l.size() + ")", () -> a.open("list", new Listing(title, l)));
    }

    private Ui.Row finding(Verdict v) {
        int c = v.isThreat() ? Ui.RED : v.level == Verdict.Level.ERROR ? Ui.MUTED : Ui.AMBER;
        String why = v.headline != null && "app".equals(v.kind) ? v.headline : v.reasons.isEmpty() ? v.plainHeadline() : Verdict.firstSentence(v.reasons.get(0), 80);
        Ui.Row r = ui.row(v.target).sub(why, c).open(() -> a.openVerdict(v));
        if ("app".equals(v.kind)) r.app(icon(pkg(v)), true); else r.icon("system".equals(v.kind) ? R.drawable.ic_k_phone : R.drawable.ic_k_file, c);
        return r;
    }

    private static String pkg(Verdict v) { return v.detail == null ? "" : v.detail.split(" ")[0]; }

    private static String key(Verdict v) { return v.uri != null ? v.uri : v.target + "|" + v.detail; }

    private String listing(Listing l) {
        // 3.0.0: what was isolated, deleted or uninstalled since the list was opened is no longer on it
        Set<String> now = new HashSet<String>();
        for (Verdict v : FindingsStore.all(a)) now.add(key(v));
        for (ScanEngine.Job j : new ScanEngine.Job[]{ScanEngine.APPS, ScanEngine.FILES, ScanEngine.USB}) for (Verdict v : j.snapshot()) now.add(key(v));
        for (UsbReports.Report r : UsbReports.list(a)) for (Verdict v : r.findings) now.add(key(v));
        for (int i = l.list.size() - 1; i >= 0; i--) if (!now.contains(key(l.list.get(i)))) l.list.remove(i);
        List<Ui.Row> rows = new ArrayList<Ui.Row>();
        for (int i = 0; i < l.list.size() && i < listLimit; i++) rows.add(finding(l.list.get(i)));
        if (rows.isEmpty()) add(ui.state("Nimic de afișat", Ui.GREEN, null)); else add(ui.group(rows));
        more(l.list.size());
        return l.title + " (" + l.list.size() + ")";
    }

    private void more(int total) {
        if (total > listLimit) second("Arată încă " + Math.min(200, total - listLimit), () -> { listLimit += 200; a.rerender(); });
    }

    private String appList() { appSearch(Integer.MAX_VALUE, false); return "Toate aplicațiile"; }

    /** Search field + the matching apps; the list changes while typing, the field stays. */
    private void appSearch(final int max, boolean onAppsPage) {
        loadApps();
        EditText q = field("search", null, "Caută o aplicație", "", false);
        q.setImeOptions(EditorInfo.IME_ACTION_SEARCH);
        q.setCompoundDrawablePadding(ui.dp(10));
        Drawable s = a.getDrawable(R.drawable.ic_k_search);
        if (s != null) { s.setTint(Ui.MUTED); s.setBounds(0, 0, ui.dp(20), ui.dp(20)); q.setCompoundDrawablesRelative(s, null, null, null); }
        final LinearLayout box = ui.column();
        add(box);
        fillApps(box, q.getText().toString(), max);
        q.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence c, int st, int n, int af) {}
            @Override public void onTextChanged(CharSequence c, int st, int b, int n) {}
            @Override public void afterTextChanged(Editable e) { fillApps(box, e.toString(), max); }
        });
    }

    private void fillApps(LinearLayout box, String query, int max) {
        box.removeAllViews();
        if (apps == null) { box.addView(ui.bar(0, 0)); return; }
        String q = plain(query);
        Map<String, Verdict> known = new HashMap<String, Verdict>();
        for (Verdict v : FindingsStore.load(a, "app")) known.put(pkg(v), v);
        long last = prefs().getLong("last_scan", 0);
        List<Ui.Row> rows = new ArrayList<Ui.Row>();
        int hits = 0;
        for (App p : apps) {
            if (!q.isEmpty() && !plain(p.label).contains(q) && !p.pkg.toLowerCase(Locale.ROOT).contains(q)) continue;
            hits++;
            if (rows.size() >= max) continue;
            Verdict v = known.get(p.pkg);
            boolean clean = v == null && last > 0 && p.updated < last;
            String st = v == null ? clean ? "Curată" : "Neverificată încă" : v.isThreat() ? "Suspectă sau periculoasă" : v.level == Verdict.Level.ERROR ? "Nu a putut fi verificată" : "De urmărit";
            rows.add(ui.row(p.label).app(icon(p.pkg), v != null).sub(st, v == null ? clean ? Ui.GREEN : Ui.MUTED : v.isThreat() ? Ui.RED : Ui.AMBER).open(() -> a.openApp(v, p.pkg, p.label)));
        }
        if (rows.isEmpty()) box.addView(ui.note("Nicio aplicație cu acest nume."));
        else box.addView(ui.group(rows));
        if (hits > max) box.addView(ui.button("Arată toate (" + hits + ")", false, x -> a.open("applist")));
    }

    /** Lower case, without diacritics, so that "camera" finds "Cameră". */
    private static String plain(String s) {
        return java.text.Normalizer.normalize(s.trim().toLowerCase(Locale.ROOT), java.text.Normalizer.Form.NFD).replaceAll("\\p{M}", "");
    }

    private void loadApps() {
        if (appsLoading || apps != null && System.currentTimeMillis() - appsAt < 15000) return;
        appsLoading = true;
        Workers.MISC.execute(() -> {
            final List<App> out = new ArrayList<App>();
            try {
                PackageManager pm = a.getPackageManager();
                for (PackageInfo p : pm.getInstalledPackages(0)) {
                    android.content.pm.ApplicationInfo ai = p.applicationInfo;
                    if (ai == null || a.getPackageName().equals(p.packageName)) continue;
                    if ((ai.flags & android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0 && (ai.flags & android.content.pm.ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0) continue;
                    App x = new App();
                    x.pkg = p.packageName; x.updated = p.lastUpdateTime;
                    try { x.label = String.valueOf(ai.loadLabel(pm)); } catch (Exception e) { x.label = p.packageName; }
                    out.add(x);
                }
            } catch (Throwable ignored) {}
            final Collator order = Collator.getInstance(new Locale("ro"));
            Collections.sort(out, (x, y) -> order.compare(x.label, y.label));
            a.ui(() -> { boolean first = apps == null; int before = first ? -1 : apps.size(); apps = out; appsAt = System.currentTimeMillis(); appsLoading = false;
                if (first || before != out.size()) if (a.on("apps", "applist", "scanset")) a.rerender(); });
        });
    }

    /** The app's icon when already loaded; otherwise asks for it and the page is drawn once more. */
    private Drawable icon(final String pkg) {
        Drawable d = icons.get(pkg);
        if (d != null || !iconsAsked.add(pkg)) return d;
        Workers.MISC.execute(() -> {
            Drawable x = null;
            try { x = a.getPackageManager().getApplicationIcon(pkg); } catch (Throwable ignored) {}
            final Drawable r = x;
            a.ui(() -> { if (r != null) { icons.put(pkg, r); iconsLoaded(); } });
        });
        return null;
    }

    private boolean iconsPosted;
    private void iconsLoaded() {
        if (iconsPosted) return;
        iconsPosted = true;
        col.postDelayed(() -> { iconsPosted = false; if (a.on("apps", "applist", "list", "privacy", "track")) a.rerender(); }, 250);
    }

    private String track() {
        if (a.trackBusy) {
            add(ui.state("Se citesc aplicațiile…", Ui.TEXT, "Prima dată durează câteva minute. Poți deschide alte pagini."));
            add(ui.bar(0, 0));
            a.status = ui.note(a.trackStep); add(a.status);
            return "Cine îmi urmărește datele?";
        }
        final List<Verdict> l = a.trackList;
        if (l != null) {
            final int[] ads = new int[l.size()], other = new int[l.size()], weight = new int[l.size()];
            List<Integer> idx = new ArrayList<Integer>();
            int with = 0;
            for (int i = 0; i < l.size(); i++) {
                for (String t : l.get(i).trackers) if (TrackerDetector.adLike(t.substring(t.indexOf('|') + 1))) ads[i]++; else other[i]++;
                weight[i] = ads[i] * 10 + other[i] * 2;
                for (Verdict.Item n : l.get(i).notes) if (n.tone >= 2) weight[i] += 15;
                if (ads[i] > 0) with++;
                idx.add(i);
            }
            Collections.sort(idx, (x, y) -> weight[y] - weight[x]);
            add(ui.state(num(with, "aplicație trimite", "aplicații trimit") + " date la reclame", with == 0 ? Ui.GREEN : Ui.AMBER, "Din " + num(l.size(), "aplicație verificată", "aplicații verificate") + "."));
            List<Ui.Row> rows = new ArrayList<Ui.Row>();
            for (int k = 0; k < idx.size() && k < listLimit; k++) {
                final int i = idx.get(k);
                boolean unusual = false;
                for (Verdict.Item n : l.get(i).notes) if ("⚠".equals(n.icon)) unusual = true;
                String s = ads[i] + other[i] == 0 ? "Fără urmăritori cunoscuți" : ads[i] == 0 ? num(other[i], "firmă", "firme") + " de statistici" : num(ads[i], "firmă", "firme") + " de reclame" + (other[i] > 0 ? " · " + other[i] + " de statistici" : "");
                rows.add(ui.row(l.get(i).target).app(icon(a.trackPkgs.get(i)), ads[i] > 0 || unusual).sub(s + (unusual ? " · permisiuni neobișnuite" : ""), ads[i] > 0 || unusual ? Ui.AMBER : ads[i] + other[i] == 0 ? Ui.GREEN : Ui.MUTED)
                    .open(() -> a.open("verdict", new MainActivity.Target(l.get(i), a.trackPkgs.get(i), null))));
            }
            if (!rows.isEmpty()) add(ui.group(rows));
            more(l.size());
            second("Verifică din nou", a::runTrackers);
        } else {
            add(ui.state("Reclame, statistici, permisiuni", Ui.TEXT, "Kira caută în aplicații firmele care primesc date despre tine."));
            primary("Verifică toate aplicațiile", a::runTrackers);
        }
        return "Cine îmi urmărește datele?";
    }

    private String system() {
        long at = prefs().getLong("system_check_at", 0);
        if (a.systemBusy) {
            add(ui.state("Verific sistemul…", Ui.TEXT, "Durează câteva minute."));
            add(ui.bar(0, 0));
            a.status = ui.note(a.systemStep); add(a.status);
            second("Oprește", () -> { a.systemStop = true; a.toast("Se oprește…"); });
            return "Sistemul telefonului";
        }
        List<Verdict> l = FindingsStore.load(a, "system");
        List<Verdict> bad = only(l, true), watch = only(l, false);
        int score = prefs().getInt("device_score", 100);
        if (at == 0) add(ui.state("Neverificat încă", Ui.TEXT, "Kira caută programe periculoase puse din fabrică."));
        else add(ui.state(!bad.isEmpty() ? num(bad.size(), "problemă găsită", "probleme găsite") : watch.isEmpty() ? "Nicio problemă găsită" : "De urmărit", !bad.isEmpty() ? Ui.RED : watch.isEmpty() ? Ui.GREEN : Ui.AMBER,
            "Ultima verificare: " + when(at) + " · scor " + score + " din 100"));
        primary("Verifică sistemul", a::runSystemCheck);
        List<PhoneCheck.Holder> holders = PhoneCheck.holders(a);
        int own = 0; for (PhoneCheck.Holder x : holders) if (!x.system && x.a11y) own++;
        int cas = PhoneCheck.strange(a);
        add(ui.group(nav(R.drawable.ic_k_eye, "Cine are Accesibilitate?", "access").sub(!PhoneCheck.readable(a) ? "Nu am putut verifica" : own == 0 ? "Nicio aplicație instalată de tine" : num(own, "aplicație instalată", "aplicații instalate") + " de tine", own == 0 ? Ui.MUTED : Ui.AMBER),
            nav(R.drawable.ic_k_lock, "Certificate adăugate în telefon", "certs").sub(cas == 0 ? "Niciunul necunoscut" : num(cas, "necunoscut", "necunoscute"), cas == 0 ? Ui.MUTED : Ui.AMBER)));
        List<Verdict> all = new ArrayList<Verdict>(bad); all.addAll(watch);
        findings("Ce am găsit", all, 20);
        if (a.systemResult != null) add(ui.group(ui.row("Raportul verificării").sub(num(a.systemResult.checkedApps, "aplicație", "aplicații") + " · " + num(a.systemResult.checkedLibs, "fișier de sistem", "fișiere de sistem"))
            .icon(R.drawable.ic_k_file).open(() -> a.open("verdict", new MainActivity.Target(a.systemResult.device, null, null)))));
        return "Sistemul telefonului";
    }

    // ------------------------------------------------------------------ 3.0.0: Accessibility, certificates, first help

    private String access() {
        List<PhoneCheck.Holder> l = PhoneCheck.holders(a);
        for (int s = 0; s < 2; s++) {
            List<Ui.Row> rows = new ArrayList<Ui.Row>();
            for (PhoneCheck.Holder h : l) if (h.system == (s == 1)) rows.add(ui.row(h.label).app(icon(h.pkg), s == 0 && h.a11y)
                .sub(h.a11y && h.notif ? "Accesibilitate și notificări" : h.a11y ? "Accesibilitate: vede ecranul și poate apăsa" : "Citește notificările", s == 0 && h.a11y ? Ui.AMBER : Ui.MUTED).open(() -> a.openApp(null, h.pkg, h.label)));
            if (s == 0 && !PhoneCheck.readable(a)) add(ui.state("Nu am putut verifica tot", Ui.AMBER, "Telefonul nu lasă Kira să citească lista completă. Uită-te chiar în setările de mai jos."));
            else if (s == 0) add(ui.state(rows.isEmpty() ? "Nicio aplicație instalată de tine" : num(rows.size(), "aplicație", "aplicații") + " cu acces mare", rows.isEmpty() ? Ui.GREEN : Ui.TEXT,
                rows.isEmpty() ? "Nicio aplicație pusă de tine nu vede ecranul și nu citește notificările." : "Păstrează accesul doar la cele pe care le cunoști și le folosești."));
            if (rows.isEmpty()) continue;
            add(ui.label(s == 0 ? "Instalate de tine" : "Venite cu telefonul"));
            add(ui.group(rows));
        }
        second("Deschide setările de Accesibilitate", () -> a.settings(Settings.ACTION_ACCESSIBILITY_SETTINGS));
        second("Deschide accesul la notificări", () -> a.settings(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS));
        return "Cine are Accesibilitate?";
    }

    private String certs() {
        List<PhoneCheck.Cert> l = PhoneCheck.certs(a);
        int strange = 0; for (PhoneCheck.Cert c : l) if (!c.known) strange++;
        add(ui.state(l.isEmpty() ? "Niciun certificat adăugat" : strange == 0 ? "Le cunoști pe toate" : num(strange, "certificat necunoscut", "certificate necunoscute"), strange == 0 ? Ui.GREEN : Ui.AMBER,
            l.isEmpty() ? "Telefonul are doar certificatele venite cu Android." : strange == 0 ? "Kira te anunță dacă apare altul." : "Dacă nu l-ai pus tu, firma sau școala ta, șterge-l."));
        for (final PhoneCheck.Cert c : l) {
            add(ui.group(ui.row(c.name).sub(c.known ? "Marcat de tine ca știut" : "Necunoscut", c.known ? Ui.MUTED : Ui.AMBER).icon(R.drawable.ic_k_lock, c.known ? Ui.ICON : Ui.AMBER)
                .detail((c.org == null ? "" : "Firma scrisă în el: " + c.org + " (oricine poate scrie orice nume)\n") + "Valabil până la: " + DateFormat.format("dd.MM.yyyy", c.until) + "\nSHA-256: " + c.sha256),
                c.known ? null : ui.row("Știu de el, e în regulă").icon(R.drawable.ic_k_check).open(() -> { PhoneCheck.accept(a, c.sha256); PhoneCheck.refresh(a, false); a.rerender(); })));
        }
        if (strange > 0) {
            add(ui.label("Cum îl ștergi"));
            add(ui.note("Setări › Securitate › Criptare și date de conectare › Certificate de încredere › fila „Utilizator”. Apasă pe certificat, apoi „Elimină”. Pe unele telefoane, caută „certificat” în Setări."));
            second("Deschide setările de securitate", () -> a.settings(Settings.ACTION_SECURITY_SETTINGS));
        }
        return "Certificate adăugate";
    }

    /** First help after a scam: works without internet, the most urgent first. */
    private String help() {
        add(ui.state("Respiră. Fă pașii în ordine.", Ui.TEXT, "Primii trei contează cel mai mult. Dacă ai instalat ceva, fă-i de pe alt telefon, cu acesta pe modul Avion."));
        add(ui.label("Acum, imediat"));
        add(ui.group(
            step("1. Sună la bancă", "Numărul de pe spatele cardului", "Sună de pe alt telefon, dacă poți. Spune: „Am dat datele cardului” sau „Am instalat o aplicație falsă”. Cere blocarea cardului și a aplicației bancare și întreabă dacă transferurile pot fi oprite. Nu suna la numărul din mesajul primit."),
            step("2. Oprește accesul aplicației", "Dacă ai instalat ceva", "Pornește modul Avion. Apoi Setări › Accesibilitate și oprește orice aplicație pe care nu o cunoști. Cu acest acces, un troian vede ecranul și apasă în locul tău."),
            step("3. Dezinstalează aplicația", "Și AnyDesk sau TeamViewer, dacă ți le-a cerut cineva", "Dacă nu se lasă dezinstalată: Setări › Securitate › Administratori dispozitiv, debifeaz-o, apoi încearcă din nou. Dacă tot nu merge, repornește în modul sigur: ține apăsat butonul de oprire, apoi ține apăsat pe „Oprire”.")));
        second("Deschide Accesibilitatea", () -> a.settings(Settings.ACTION_ACCESSIBILITY_SETTINGS));
        second("Vezi lista aplicațiilor", () -> a.show("apps"));
        add(ui.label("Apoi, în aceeași zi"));
        add(ui.group(
            step("4. Schimbă parolele de pe ALT dispozitiv", "Întâi e-mailul, apoi banca", "De pe telefonul atins, parola nouă poate fi furată și ea. Începe cu e-mailul: cu el se resetează toate celelalte. Alege „Deconectează toate dispozitivele” și pornește verificarea în doi pași."),
            step("5. Ai dat un cod de WhatsApp?", "Intră din nou în cont", "Reinstalează WhatsApp și cere un cod nou: cel care ți-a luat contul este scos. Verifică Setări › Dispozitive conectate. Anunță-ți prietenii să nu trimită bani. Dacă ai format un cod cu * sau #, formează ##002# ca să oprești redirecționarea apelurilor."),
            step("6. Păstrează dovezile", "Capturi, numere, linkuri, extrase", "Nu șterge mesajele. Fă capturi cu mesajul, numărul, linkul și plata. Depune plângere la poliție: banca o poate cere."),
            step("7. Raportează la DNSC", "1911 sau pnrisc.dnsc.ro", "1911 este numărul Directoratului Național de Securitate Cibernetică. DNSC nu te sună el ca să ceară date.")));
        second("Pregătește apelul la 1911", () -> a.dial("1911"));
        add(ui.label("Ai grijă și după"));
        add(ui.group(
            step("Nu plăti pe nimeni „să recupereze banii”", "E a doua înșelătorie", "Cei care promit recuperarea contra unei taxe sunt adesea aceiași hoți. Doar banca și poliția te pot ajuta."),
            step("Ai dat poza buletinului?", "Verifică dacă apar credite pe numele tău", "Cere un raport de la Biroul de Credit și anunță poliția. Fii atent la contracte sau credite pe care nu le-ai cerut."),
            step("Troianul a avut Accesibilitate?", "Cel mai sigur: resetare din fabrică", "Salvează doar pozele și contactele, nu aplicațiile, apoi resetează telefonul și instalează aplicațiile din magazin. Schimbă parolele încă o dată după resetare.")));
        return "Am fost păcălit, ce fac?";
    }

    private Ui.Row step(String title, String sub, String detail) { return ui.row(title).sub(sub).detail(detail); }

    // ------------------------------------------------------------------ the result of one check

    private String verdict(final MainActivity.Target t) {
        final Verdict v = t.v;
        final boolean app = t.pkg != null, link = "link".equals(v.kind), msg = "message".equals(v.kind), sysApp = "system".equals(v.kind) && v.detail != null && !v.detail.isEmpty();
        final boolean pending = t.loading && v.reasons.isEmpty() && v.sha256 == null;   // opened from the list of apps, not analysed yet
        if (pending) add(ui.state("Se verifică…", Ui.TEXT, "Kira citește permisiunile și codul aplicației."));
        else add(ui.state(v.plainHeadline(), color(v), v.plainSummary()));
        if (t.loading) add(ui.bar(0, 0));
        if ("qr".equals(v.kind)) add(selectable(v.target));
        else if (!app && !v.target.isEmpty() && (link || !v.detail.isEmpty())) add(ui.note(link ? v.target : v.detail));
        if (v.redirectTo != null) { TextView r = ui.note("Te trimite către: " + v.redirectTo); r.setTextColor(Ui.AMBER); add(r); }
        if (pending) return title(v);

        if (app && v.isThreat() && !v.preinstalled) primary("Dezinstalează", () -> a.uninstall(t.pkg));
        if (app && v.preinstalled && v.level != Verdict.Level.CLEAN) add(ui.note("Aplicația a venit cu telefonul, deci nu se poate dezinstala. " + (v.isThreat()
            ? "Nu o dezactiva în grabă: unele sunt necesare telefonului. Caută întâi „A doua opinie” mai jos." : "Ce vezi aici e doar de știut.")));
        if (!app && t.uri != null && v.isThreat()) primary("Mută în carantină", () -> a.isolate(v, t.uri));
        if (sysApp) primary("Dezactivează din setările Android", () -> a.appSettings(pkg(v), "Apasă „Dezactivează” (sau „Oprire forțată” și retrage permisiunile)."));

        List<Ui.Row> rows = new ArrayList<Ui.Row>();
        for (Verdict.Item n : v.notes) {
            if (v.isThreat() && n.tone == 0) continue;                 // "good privacy" or "permissions fit" under a red result would say the opposite
            Ui.Row r = ui.row(n.title).emoji(n.icon); r.detail(n.detail); rows.add(r);
        }
        if (v.aiNote != null) rows.add(ui.row(v.aiNote));
        if (!rows.isEmpty()) add(ui.group(rows));

        rows = new ArrayList<Ui.Row>();
        if (!v.items.isEmpty()) {
            int on = 0, odd = 0;
            for (Verdict.Item i : v.items) { if (i.on) on++; if (i.tone >= 2) odd++; }
            boolean asked = "cerută".equals(v.items.get(0).state.replace("⚠ ", ""));   // an APK file that is not installed
            if ("system".equals(v.kind)) rows.add(ui.row("Starea telefonului").sub(num(v.items.size(), "verificare", "verificări")).icon(R.drawable.ic_k_phone).open(() -> a.open("perms", t)));
            else rows.add(ui.row("Permisiuni").sub((asked ? num(v.items.size(), "cerută", "cerute") : on + " din " + v.items.size() + " permise") + (odd > 0 ? " · " + num(odd, "neobișnuită", "neobișnuite") : ""), odd > 0 ? Ui.AMBER : Ui.MUTED)
                .icon(R.drawable.ic_k_lock).open(() -> a.open("perms", t)));
        }
        if (v.reasons.size() > 1 || v.reasons.size() == 1 && !Verdict.firstSentence(v.reasons.get(0), 170).equals(v.reasons.get(0)))
            rows.add(ui.row("De ce?").sub(num(v.reasons.size(), "motiv", "motive")).icon(R.drawable.ic_k_about).open(() -> a.open("why", v)));
        if (app || v.pro != null) rows.add(ui.row("Raport Pro").sub("Toate detaliile, export PDF").icon(R.drawable.ic_k_plus).open(() -> a.proReport(v, t.pkg)));
        if (v.sha256 != null) rows.add(ui.row("A doua opinie").sub("VirusTotal, doar amprenta").icon(R.drawable.ic_k_second).open(() -> a.virusTotalCheck(v)));
        if (t.canDeep && t.uri != null) rows.add(ui.row("Scanare completă").sub("Citește tot fișierul, nu doar o parte").icon(R.drawable.ic_k_search).open(() ->
            a.ask("Scanare completă?", "Regulile vor citi tot fișierul (" + v.detail + "), nu doar bucăți din el. Poate dura câteva minute și consumă baterie. O poți opri din pagina Fișiere.", "Pornește", () -> { a.show("files"); a.scanSingleFile(t.uri, true); })));
        if (v.shortened) rows.add(ui.row("Află destinația").sub("Linkul este scurtat").icon(R.drawable.ic_k_open).open(() -> a.resolveShort(v)));
        if (v.blockHost != null && !AutoQuarantine.isBlocked(AutoQuarantine.blocked(a), v.blockHost))
            rows.add(ui.row("Blochează site-ul").sub(v.blockHost + ", în filtrul web").icon(R.drawable.ic_k_web).open(() -> {
                AutoQuarantine.blockSite(a, v.blockHost);
                a.toast(WebFilterVpn.isRunning() ? "Blocat pe tot telefonul." : "Adăugat. Se blochează când pornești filtrul web din Setări.");
                a.rerender();
            }));
        if (sysApp) {
            rows.add(ui.row("Ce fac acum?").sub("Pașii pentru dezactivare").icon(R.drawable.ic_k_about).open(() -> a.open("text", new String[]{"Pașii următori", v.capabilities == null ? SystemDefense.disableSteps(v.target, pkg(v), null) : v.capabilities, null})));
            rows.add(ui.row("Copiază comanda").sub("Pentru calculator (ADB)").icon(R.drawable.ic_k_file).open(() -> {
                ClipboardManager cm = a.getSystemService(ClipboardManager.class);
                if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("adb", "adb shell pm disable-user --user 0 " + pkg(v)));
                a.toast("Comanda a fost copiată.");
            }));
        }
        if (v.isThreat()) rows.add(ui.row("Am fost păcălit, ce fac?").sub(app ? "Dacă ai folosit-o deja" : "Dacă ai apăsat, ai plătit sau ai dat date").icon(R.drawable.ic_k_warn).open(go("help")));
        if (!Prefs.pro(a)) rows.add(ui.row("Detalii tehnice").sub("Amprentă, surse, textul complet").icon(R.drawable.ic_k_file).open(() -> a.open("tech", v)));
        add(ui.group(rows));

        if (app) {
            if (v.preinstalled && v.level != Verdict.Level.CLEAN) second("Deschide în setările Android", () -> a.appSettings(t.pkg, null));
            else if (v.level != Verdict.Level.CLEAN && !v.isThreat()) second("Dezinstalează", () -> a.uninstall(t.pkg));
            if (v.items.isEmpty() && !(v.preinstalled && v.level != Verdict.Level.CLEAN)) second("Deschide în setările Android", () -> a.appSettings(t.pkg, null));
            if (v.level != Verdict.Level.CLEAN && !t.loading) second("Am încredere în ea", () -> a.trust(t));
        } else if (t.uri != null && v.level == Verdict.Level.INFO) second("Mută în carantină", () -> a.isolate(v, t.uri));
        if (Prefs.pro(a)) { add(ui.label("Detalii tehnice (Kira Pro)")); add(selectable(v.report())); }   // Pro: open everywhere
        return title(v);
    }

    /** Same meaning on every page: red = threat, amber = worth a look, green = nothing found. */
    private static int color(Verdict v) {
        return v.isThreat() ? Ui.RED : v.level == Verdict.Level.INFO ? Ui.AMBER : v.level == Verdict.Level.CLEAN ? Ui.GREEN : Ui.MUTED;
    }

    private static String title(Verdict v) {
        if ("link".equals(v.kind)) return "Link";
        if ("message".equals(v.kind)) return "Mesaj";
        if ("qr".equals(v.kind)) return "Cod QR";
        if ("system".equals(v.kind) && (v.detail == null || v.detail.isEmpty())) return "Raportul verificării";
        return v.target == null || v.target.isEmpty() ? "Rezultat" : v.target.length() > 48 ? v.target.substring(0, 47) + "…" : v.target;
    }

    private View selectable(String s) {
        LinearLayout c = ui.card();
        TextView t = ui.text(s, 14, 0xFFD5D5DC);
        t.setTextIsSelectable(true);
        c.addView(t);
        return c;
    }

    private String perms(MainActivity.Target t) {
        if ("system".equals(t.v.kind)) {
            List<Ui.Row> rows = new ArrayList<Ui.Row>();
            for (Verdict.Item i : t.v.items) rows.add(ui.row(i.title).emoji(i.icon).sub(i.state, i.tone >= 2 ? Ui.AMBER : Ui.MUTED).detail(i.detail));
            add(ui.group(rows));
            return "Starea telefonului";
        }
        String[] names = {"Permisiuni obișnuite", "Acces special", "Doar în „Toate permisiunile”"};
        String[] where = {"Le vezi și în Android, pe pagina aplicației, la Permisiuni. Notificările au rândul lor acolo.",
            "Android le ține în altă parte: Setări › Aplicații › Acces special, iar Accesibilitatea în pagina ei. De aceea nu apar la Permisiuni.",
            "Se dau la instalare și nu au comutator. În Android: Permisiuni › cele trei puncte › Toate permisiunile."};
        for (int s = 0; s < names.length; s++) {
            List<Ui.Row> rows = new ArrayList<Ui.Row>();
            for (int pass = 0; pass < 2; pass++) for (Verdict.Item i : t.v.items) if (i.section == s && i.on == (pass == 0))
                rows.add(ui.row(i.title).emoji(i.icon).sub(i.state.replace("⚠ ", ""), i.tone >= 2 ? Ui.AMBER : i.on ? Ui.TEXT : Ui.MUTED).detail(i.detail));
            if (rows.isEmpty()) continue;
            add(ui.label(names[s]));
            add(ui.note(where[s]));
            add(ui.group(rows));
        }
        if (t.pkg != null) second("Schimbă în setările Android", () -> a.appSettings(t.pkg, "Intră la „Permisiuni” și retrage ce nu e necesar."));
        return "Permisiuni";
    }

    private String why(Verdict v) { for (String r : v.reasons) add(selectable(r)); return "De ce?"; }

    private String tech(Verdict v) { add(selectable(v.report())); return "Detalii tehnice"; }

    private String proReport(final String[] r) {
        View v = ProReport.view(a, ui, r[1]);
        v.setPadding(0, 0, 0, 0);
        add(v);
        second("Salvează ca PDF", () -> a.exportReport(r[0], r[1], true));
        second("Salvează ca text", () -> a.exportReport(r[0], r[1], false));
        return "Raport Pro";
    }

    /** A page with only a text: {title, text, null}. */
    private String text(String[] t) { add(selectable(t[1])); return t[0]; }

    // ------------------------------------------------------------------ Fișiere

    private String files() {
        ScanEngine.Job job = ScanEngine.FILES;
        boolean all = a.hasAllFilesAccess(), watch = GuardService.watchWanted(a);
        if (job.running) primary("Se scanează… vezi progresul", () -> a.openScan(job));
        else if (all) primary("Scanează toată memoria", () -> { ScanEngine.startFiles(a, null); a.openScan(job); });
        else primary("Permite scanarea întregii memorii", a::requestAllFiles);
        if (a.singleBusy) { add(ui.note("Se scanează fișierul ales…")); add(ui.bar(0, 0)); second("Oprește", a::stopSingle); }
        int n = prefs().getInt("watch_count", 0);
        add(ui.note(!all ? "Android cere „Acces la toate fișierele”. Sunt citite doar pe telefon." : watch ? "Fișierele noi sunt verificate automat" + (n > 0 ? " · " + n + " până acum" : "")
            : "Verificarea automată a fișierelor noi e oprită."));
        if (all && !watch) add(ui.group(nav(R.drawable.ic_k_shield, "Pornește verificarea automată", "prot")));
        add(ui.group(
            ui.row("Alege un folder").icon(R.drawable.ic_nav_files).open(() -> { if (job.running) a.toast("O scanare rulează deja."); else a.pickFolder(); }),
            ui.row("Alege un fișier").sub("De exemplu un APK primit").icon(R.drawable.ic_k_file).open(() -> { if (!a.singleBusy) a.pickFile(MainActivity.REQ_FILE); })));
        List<UsbGuard.Medium> media = UsbGuard.mounted(a);
        int q = new Quarantine(a).list().size(), ub = FindingsStore.load(a, "usb").size();
        add(ui.group(
            nav(R.drawable.ic_k_usb, "Stick USB / card SD", "usb").sub(ScanEngine.USB.running ? "Se verifică acum" : ub > 0 ? num(ub, "amenințare", "amenințări") : media.isEmpty() ? "Niciunul conectat" : "Conectat: " + name(media.get(0)), ub > 0 ? Ui.RED : Ui.MUTED),
            nav(R.drawable.ic_k_lock, "Carantină", "quar").sub(q == 0 ? "Goală" : num(q, "fișier izolat", "fișiere izolate"))));
        List<Verdict> found = job.running ? job.snapshot() : FindingsStore.load(a, "file");
        List<Verdict> bad = only(found, true), info = only(found, false);
        findings("Amenințări", bad, 10);
        findings("De urmărit", info, 5);
        if (found.isEmpty() && !job.running) {
            long at = prefs().getLong("last_files_scan", 0);
            add(ui.label("Rezultate"));
            add(ui.state(at == 0 ? "Încă nicio scanare completă" : "Nicio amenințare", at == 0 ? Ui.TEXT : Ui.GREEN, at == 0 ? "Aici apar fișierele găsite, cele periculoase primele." : "Ultima scanare: " + when(at)));
        }
        return "Fișiere";
    }

    private static String name(UsbGuard.Medium m) { return m.label == null || m.label.isEmpty() ? "mediu extern" : m.label; }

    private String usb() {
        ScanEngine.Job job = ScanEngine.USB;
        List<UsbGuard.Medium> media = UsbGuard.mounted(a);
        if (job.running) primary("Se verifică… vezi progresul", () -> a.openScan(job));
        else if (media.isEmpty()) add(ui.state("Niciun stick sau card conectat", Ui.TEXT, "Când conectezi unul, butonul de verificare apare aici."));
        else for (UsbGuard.Medium m : media) primary("Verifică „" + name(m) + "”", () -> a.usbStart(m.uuid));
        List<UsbReports.Report> l = UsbReports.list(a);
        if (!l.isEmpty()) {
            add(ui.label("Rapoarte"));
            List<Ui.Row> rows = new ArrayList<Ui.Row>();
            for (UsbReports.Report r : l) rows.add(ui.row(r.label).icon(R.drawable.ic_k_usb, r.threats > 0 ? Ui.RED : Ui.ICON)
                .sub((r.time == 0 ? "Raport mai vechi" : when(r.time)) + " · " + num(r.scanned, "fișier", "fișiere") + " · " + num(r.threats, "amenințare", "amenințări"), r.threats > 0 ? Ui.RED : Ui.MUTED)
                .open(() -> a.open("usbreport", r.id)));
            add(ui.group(rows));
            add(ui.note("După ce scoți cardul, raportul rămâne doar aici. Nu mai apare ca alertă."));
        }
        return "Stick USB / card SD";
    }

    private String usbReport(final String id) {
        final UsbReports.Report r = UsbReports.get(a, id);
        if (r == null) { add(ui.state("Raportul a fost șters", Ui.TEXT, null)); return "Raport"; }
        boolean here = UsbReports.connected(a, r.path);
        add(ui.state(r.threats > 0 ? num(r.threats, "amenințare", "amenințări") : r.partial ? "Verificat doar parțial" : "Nicio amenințare", r.threats > 0 ? Ui.RED : r.partial ? Ui.AMBER : Ui.GREEN,
            num(r.scanned, "fișier verificat", "fișiere verificate") + (r.time == 0 ? "." : ", " + when(r.time) + ".") + (here ? " Este conectat acum." : " A fost scos.")));
        final List<Verdict> bad = only(r.findings, true), watch = only(r.findings, false);
        findings("Amenințări", bad, 10);
        add(ui.group(
            watch.isEmpty() ? null : ui.row("De urmărit").sub(num(Math.max(watch.size(), r.warnings), "semn slab", "semne slabe")).icon(R.drawable.ic_k_warn, Ui.AMBER).open(() -> a.open("list", new Listing("De urmărit", watch))),
            r.normal == 0 ? null : ui.row("Fișiere de sistem normale").sub(num(r.normal, "program", "programe") + " ale cardului de instalare").icon(R.drawable.ic_k_check, Ui.GREEN),
            r.unchecked == null || r.unchecked.isEmpty() ? null : ui.row("Neverificate").sub(r.unchecked).icon(R.drawable.ic_k_file),
            r.old == null ? null : ui.row("Textul raportului").icon(R.drawable.ic_k_file).open(() -> a.open("text", new String[]{r.label, r.old, null}))));
        second("Șterge raportul", () -> { UsbReports.delete(a, id); a.toast("Raportul a fost șters."); a.back(); });
        return r.label;
    }

    private String quarantine() {
        List<Quarantine.Item> l = new Quarantine(a).list();
        if (l.isEmpty()) add(ui.state("Goală", Ui.GREEN, "Aici ajung fișierele periculoase, izolate."));
        List<Ui.Row> rows = new ArrayList<Ui.Row>();
        for (Quarantine.Item i : l) rows.add(ui.row(i.name).sub("Izolat " + when(i.time), Ui.RED).icon(R.drawable.ic_k_file).open(() -> a.open("quarfile", i)));
        if (!rows.isEmpty()) add(ui.group(rows));
        return "Carantină";
    }

    private String quarantineFile(final Quarantine.Item i) {
        add(ui.state("Izolat " + when(i.time), Ui.RED, i.reason));
        add(selectable("SHA-256: " + i.sha256));
        primary("Șterge definitiv", () -> a.ask("Ștergi definitiv?", i.name + " nu va mai putea fi recuperat.", "Șterge", () -> {
            new Quarantine(a).delete(i.id);
            Notifier.cancel(a, ("q" + i.name).hashCode());
            Workers.MISC.execute(() -> History.add(a, History.ACTION, "Șters definitiv din carantină: " + i.name, null, null));
            a.back();
        }));
        second("Restaurează", () -> a.restore(i));
        return i.name;
    }

    // ------------------------------------------------------------------ Linkuri

    private String links() {
        final EditText in = field("message", null, "Lipește aici un link sau tot mesajul primit", "", false);
        in.setContentDescription("Link sau mesaj");
        if (a.linkBusy) add(ui.bar(0, 0));
        primary("Verifică", () -> a.checkLinks(in.getText().toString()));
        second("Lipește și verifică", () -> {
            ClipboardManager cm = a.getSystemService(ClipboardManager.class);
            ClipData c = cm == null ? null : cm.getPrimaryClip();
            if (c == null || c.getItemCount() == 0) { a.toast("Nu ai copiat niciun text."); return; }
            String t = String.valueOf(c.getItemAt(0).coerceToText(a));
            in.setText(t);
            a.checkLinks(t);
        });
        boolean on = Prefs.onlineLinkCheck(a);
        add(ui.group(a.linkResults.isEmpty() ? null : nav(R.drawable.ic_k_clock, "Ultimul rezultat", "linkres"),
            ui.row("Verifică un cod QR dintr-o poză").sub("Fără cameră. Nu deschide și nu salvează nimic").icon(R.drawable.ic_k_search).open(() -> { if (!a.linkBusy) a.pickQr(); }),
            nav(R.drawable.ic_k_web, "Verificare online", "sb").sub(on ? "Pornită · linkul nu este trimis" : "Oprită · acum verifică doar pe telefon", on ? Ui.GREEN : Ui.MUTED),
            nav(R.drawable.ic_k_msg, "Verifică direct din mesaje", "how")));
        add(ui.group(nav(R.drawable.ic_k_warn, "Am fost păcălit, ce fac?", "help").sub("Pașii, în ordine. Merge și fără internet")));
        a.checkPendingLink();
        return "Linkuri";
    }

    private String linkResults() {
        if (a.linkResults.isEmpty()) add(ui.state("Niciun rezultat", Ui.TEXT, null));
        for (Verdict v : a.linkResults) {
            int c = color(v);
            LinearLayout s = ui.state(v.plainHeadline(), c, v.plainSummary());
            if ("link".equals(v.kind) || !v.target.isEmpty()) { TextView t = ui.muted(v.target.length() > 90 ? v.target.substring(0, 89) + "…" : v.target); t.setPadding(0, ui.dp(8), 0, 0); s.addView(t); }
            TextView more = ui.muted("Detalii"); more.setTextColor(Ui.BLUE); more.setPadding(0, ui.dp(8), 0, 0); s.addView(more);
            s.setOnClickListener(x -> a.open("verdict", new MainActivity.Target(v, null, null)));
            add(s);
        }
        return "Rezultat";
    }

    private String how() {
        add(ui.group(ui.row("1. Ține apăsat pe mesaj").sub("Selectează textul"), ui.row("2. Alege „Verifică cu Kira”").sub("Uneori este sub cele trei puncte")));
        add(ui.note("Merge și cu „Distribuie”, apoi Kira."));
        return "Linkuri din mesaje";
    }

    // ------------------------------------------------------------------ Setări

    private String settings() {
        boolean guard = GuardService.guardWanted(a), web = WebFilterVpn.isRunning(), pro = Prefs.pro(a);
        long db = prefs().getLong("db_updated_at", 0);
        KnowledgePack p = KnowledgePacks.active(a);
        add(ui.label("Protecție"));
        add(ui.group(nav(R.drawable.ic_k_shield, "Protecție automată", "prot").value(guard ? "Pornită" : "Oprită", guard ? Ui.GREEN : Ui.MUTED),
            nav(R.drawable.ic_k_web, "Filtru web", "filter").value(web ? "Pornit" : "Oprit", web ? Ui.GREEN : Ui.MUTED),
            nav(R.drawable.ic_nav_apps, "Scanarea aplicațiilor", "scanset")));
        add(ui.label("Actualizări"));
        String day = when(db);
        add(ui.group(nav(R.drawable.ic_k_down, "Actualizare semnături", "sig").value(a.updating ? "Se lucrează…" : db == 0 ? "Din aplicație" : day.startsWith("azi") ? "Azi" : day.startsWith("ieri") ? "Ieri" : day.split(",")[0], day.startsWith("azi") ? Ui.GREEN : Ui.MUTED),
            nav(R.drawable.ic_k_box, "Pachete de cunoștințe", "pack").value(p == null ? "Niciunul" : "v" + p.version)));
        add(ui.label("Verificări online, opționale"));
        boolean sb = Prefs.onlineLinkCheck(a), vt = !Prefs.virusTotalKey(a).isEmpty();
        add(ui.group(nav(R.drawable.ic_nav_links, "Linkuri, cu Google", "sb").value(sb ? "Pornit" : "Oprit", sb ? Ui.GREEN : Ui.MUTED),
            nav(R.drawable.ic_k_second, "VirusTotal", "vt").value(vt ? "Cu cheie" : "Fără cheie", vt ? Ui.GREEN : Ui.MUTED)));
        add(ui.label("Datele tale"));
        add(ui.group(nav(R.drawable.ic_k_lock, "Confidențialitate și internet", "priv").value(Prefs.offline(a) ? "Offline" : null, Ui.GREEN), nav(R.drawable.ic_k_clock, "Istoric", "hist")));
        add(ui.label("Altele"));
        add(ui.group(nav(R.drawable.ic_nav_home, "Ecranul Acasă", "look").value("panel".equals(prefs().getString("home_look", "simple")) ? "Panou" : "Simplu"),
            nav(R.drawable.ic_k_plus, "Kira Pro, gratuit", "pro").value(pro ? "Pornit" : "Oprit", pro ? Ui.GREEN : Ui.MUTED),
            nav(R.drawable.ic_k_msg, "Linkuri din mesaje", "how"), nav(R.drawable.ic_k_about, "Despre Kira", "about")));
        return "Setări";
    }

    private String look() {
        boolean panel = "panel".equals(prefs().getString("home_look", "simple"));
        add(ui.group(ui.row("Simplu").sub("Starea telefonului și ce cere atenția ta").choice(!panel, () -> look("simple")),
            ui.row("Panou").sub("Șase butoane mari, fiecare cu starea lui").choice(panel, () -> look("panel"))));
        second("Vezi ecranul Acasă", () -> a.show("home"));
        return "Ecranul Acasă";
    }

    private void look(String x) { prefs().edit().putString("home_look", x).apply(); a.rerender(); }

    private String protection() {
        final boolean canRead = FileWatcher.canRead(a);
        long daily = prefs().getLong("daily_scan_at", 0);
        add(ui.group(
            ui.row("Fișiere noi").sub(canRead ? "Descărcări, WhatsApp, Telegram, Bluetooth" : "Cere „Acces la toate fișierele”").toggle(Prefs.watchFiles(a) && canRead, (s, on) -> {
                if (on && !FileWatcher.canRead(a)) {
                    s.setChecked(false);
                    a.requestAllFiles();
                    return;
                }
                prefs().edit().putBoolean("watch_files", on).apply();
                GuardService.start(a);
            }),
            ui.row("Aplicații noi").sub("Imediat după instalare sau actualizare").toggle(Prefs.installGuard(a), (s, on) -> { prefs().edit().putBoolean("install_guard", on).apply(); GuardService.start(a); }),
            ui.row("Scanare zilnică").sub(daily == 0 ? "Când bateria nu e descărcată" : "Ultima: " + when(daily)).toggle(Prefs.dailyScan(a), (s, on) -> { prefs().edit().putBoolean("daily_scan", on).apply(); KiraJobService.schedule(a); }),
            pref("usb_guard", UsbGuard.enabled(a), "Stickuri și carduri", "Când le conectezi, doar citire"),
            pref("auto_quarantine", AutoQuarantine.enabled(a), "Izolează singură malware-ul", "Doar cel confirmat"),
            pref("access_guard", prefs().getBoolean("access_guard", true), "Alertă la acces periculos", "Când o aplicație din afara magazinului primește Accesibilitate sau acces la notificări")));
        String last = prefs().getString("watch_last", null);
        if (last != null) add(ui.note("Ultimul fișier verificat automat: " + last));
        add(ui.group(nav(R.drawable.ic_k_web, "Site-uri blocate de Kira", "blocked").value(String.valueOf(AutoQuarantine.blocked(a).size()))));
        return "Protecție automată";
    }

    private String blocked() {
        List<String> l = new ArrayList<String>(AutoQuarantine.blocked(a));
        Collections.sort(l);
        List<Ui.Row> rows = new ArrayList<Ui.Row>();
        for (String h : l) rows.add(ui.row(h).icon(R.drawable.ic_k_web));
        if (rows.isEmpty()) add(ui.state("Niciun site blocat", Ui.TEXT, "Aici apar site-urile periculoase găsite de Kira."));
        else { add(ui.group(rows)); second("Golește lista", () -> { AutoQuarantine.unblockAll(a); a.rerender(); }); }
        return "Site-uri blocate";
    }

    private String filter() {
        boolean on = WebFilterVpn.isRunning(), starting = !on && WebFilterVpn.isStarting();
        String problem = WebFilterVpn.problem;
        add(ui.state(on ? "Filtrul este pornit" : starting ? "Filtrul pornește…" : "Filtrul este oprit", on ? Ui.GREEN : Ui.TEXT,
            on ? num(prefs().getLong("filter_blocked", 0), "cerere blocată", "cereri blocate") : starting ? "Kira verifică întâi că internetul va merge." : otherVpn() ? "Ai alt VPN pornit. Filtrul Kira l-ar opri." : "Blochează site-urile periculoase în toate aplicațiile."));
        if (!on && !starting && problem != null) {
            add(ui.note(problem));
            if (WebFilterVpn.problemDetails != null) add(ui.note(WebFilterVpn.problemDetails));
        }
        if (!on && !starting && prefs().getBoolean(WebFilterVpn.RETRY, false)) {
            add(ui.note("Kira încearcă singură din nou, la fiecare 15 minute și când o deschizi."));
            second("Nu mai încerca", () -> { prefs().edit().remove(WebFilterVpn.RETRY).apply(); a.rerender(); });
        }
        if (on || starting) second("Oprește filtrul", a::toggleFilter); else primary("Pornește filtrul", a::toggleFilter);
        long lost = WebFilterVpn.dropped.get();
        if (on && lost > 20) add(ui.note(num(lost, "întrebare lăsată", "întrebări lăsate") + " fără răspuns, pentru că erau prea multe deodată. Aplicațiile le repetă singure."));
        add(ui.label("Ce blochează"));
        add(ui.group(filterRow("filter_threats", prefs().getBoolean("filter_threats", true), "Site-uri periculoase", "Malware, phishing, înșelătorii"),
            filterRow("filter_adult", Prefs.filterAdult(a), "Site-uri pentru adulți", null), filterRow("filter_gambling", Prefs.filterGambling(a), "Jocuri de noroc", null)));
        add(ui.group(nav(R.drawable.ic_k_web, "Site-uri blocate de Kira", "blocked").value(String.valueOf(AutoQuarantine.blocked(a).size()))));
        if (on) {
            String fixed = WebFilterVpn.privateDns(a);
            if (fixed != null) add(ui.note("În Android este setat un „DNS privat” (" + fixed + "). Numele site-urilor pot trece pe lângă filtru. Alege „Automat” în Setări Android › Conexiune › DNS privat."));
            add(ui.note("Un site tot se deschide? Închide și redeschide browserul. Dacă nu ajută, caută în setările browserului „DNS securizat” și oprește-l: prin el, browserul ocolește filtrul."));
        }
        if (on) add(ui.note("De la pornire: " + num(WebFilterVpn.asked.get(), "întrebare", "întrebări") + " de la aplicații, " + num(WebFilterVpn.answered.get(), "răspuns", "răspunsuri")
            + ", " + WebFilterVpn.failed.get() + " fără răspuns de la rețea."));
        return "Filtru web";
    }

    private Ui.Row filterRow(String key, boolean on, String title, String sub) {
        return ui.row(title).sub(sub).toggle(on, (s, now) -> { prefs().edit().putBoolean(key, now).apply(); WebFilterVpn.categoriesChanged(a); });
    }

    private String scanSettings() {
        add(ui.group(pref("scan_system", prefs().getBoolean("scan_system", false), "Include aplicațiile de sistem", "Mai lent")));
        add(ui.label("Aplicații de încredere"));
        Set<String> set = prefs().getStringSet("trusted_apps", new HashSet<String>());
        if (set.isEmpty()) add(ui.note("Niciuna. Le poți marca din pagina unei aplicații."));
        else {
            List<Ui.Row> rows = new ArrayList<Ui.Row>();
            for (String x : set) {
                String pkg = x.split("\\|")[0], label = pkg;
                try { label = String.valueOf(a.getPackageManager().getApplicationInfo(pkg, 0).loadLabel(a.getPackageManager())); } catch (Exception ignored) {}
                rows.add(ui.row(label).app(icon(pkg), false).sub("Marcată de tine"));
            }
            add(ui.group(rows));
            second("Resetează lista", () -> { AppScanner.clearTrusted(a); a.rerender(); });
        }
        return "Scanarea aplicațiilor";
    }

    private long dbTime() { long t = prefs().getLong("db_updated_at", 0); return t == 0 ? BuildInfo.lastUpdate(a) : t; }

    private String signatures() {
        long at = prefs().getLong("db_updated_at", 0);
        long[] st = a.stats();
        String known = st == null ? "Se numără site-urile…" : num(st[1] + st[2], "site periculos cunoscut", "site-uri periculoase cunoscute") + ".";
        add(ui.state(at == 0 ? "Lista din aplicație" : "Actualizate " + when(at), at != 0 && System.currentTimeMillis() - at < 7L * 24 * 3600 * 1000 ? Ui.GREEN : Ui.TEXT, known));
        final EditText[] key = new EditText[1];
        primary(a.updating ? "Se lucrează…" : "Actualizează acum", () -> {
            if (a.updating) return;
            prefs().edit().putString("mb_key", key[0].getText().toString().trim()).apply();
            a.runUpdate();
        });
        if (a.updating) { add(ui.bar(0, 0)); a.status = ui.note(a.updateStep); add(a.status); }
        else if (a.updateRan) add(ui.note(prefs().getString("update_status", "").trim()));
        add(ui.group(ui.row("Automat, în fiecare zi").sub("Doar pe Wi-Fi").toggle(Prefs.autoUpdate(a), (s, on) -> { prefs().edit().putBoolean("auto_update", on).apply(); KiraJobService.schedule(a); })));
        key[0] = field("abuse", "Cheie abuse.ch, opțională", "Lipește cheia aici", Prefs.bazaarKey(a), true);
        key[0].addTextChangedListener(new TextWatcher() {   // no separate "Salvează": the key is kept as soon as it is pasted
            @Override public void beforeTextChanged(CharSequence s, int st, int c, int af) {}
            @Override public void onTextChanged(CharSequence s, int st, int b, int c) {}
            @Override public void afterTextChanged(Editable s) { prefs().edit().putString("mb_key", s.toString().trim()).apply(); }
        });
        add(ui.group(ui.row("De unde iau cheia?").sub("auth.abuse.ch").icon(R.drawable.ic_k_open).open(() -> a.web("https://auth.abuse.ch/")),
            ui.row("Importă dintr-un fișier").icon(R.drawable.ic_k_file).open(() -> { if (!a.updating) a.pickFile(MainActivity.REQ_IMPORT); }),
            nav(R.drawable.ic_k_plus, "Ce conțin listele", "lists")));
        return "Actualizare semnături";
    }

    private static String n(long x) { return String.format(Locale.GERMANY, "%,d", x); }

    private String lists() {
        long[] st = a.stats();
        if (st == null) { add(ui.note("Se numără semnăturile…")); add(ui.bar(0, 0)); }
        else add(ui.group(ui.row("Malware și phishing").sub("site-uri").value(n(st[1])), ui.row("Înșelătorii, magazine false").sub("site-uri").value(n(st[2])),
            ui.row("Fișiere malware").sub("amprente").value(n(st[0])), ui.row("Reguli de comportament").value(n(ContentRules.get(a).size())),
            ui.row("Site-uri pentru adulți").value(n(st[3])), ui.row("Jocuri de noroc").value(n(st[4]))));
        String s = prefs().getString("update_status", "").trim(), built = prefs().getString("db_built_at", null);
        if (!s.isEmpty()) { add(ui.label("Ultima actualizare")); add(selectable(s)); }
        else if (built != null) add(ui.note("Inclusă în aplicație: " + built));
        return "Ce conțin listele";
    }

    private String pack() {
        KnowledgePack p = KnowledgePacks.active(a), prev = KnowledgePacks.previous(a);
        if (p == null) add(ui.state("Niciun pachet instalat", Ui.TEXT, "Kira merge normal și fără."));
        else {
            String sum = KnowledgePacks.summary(a);
            add(ui.state(p.id + ", versiunea " + p.version, Ui.GREEN, (p.description + (sum.isEmpty() ? "" : "\n" + sum)).trim()));
        }
        add(ui.label("De unde îl iau?"));
        add(ui.note(p == null ? "Încă nu există un pachet publicat. Când apare, îl iei doar de pe pagina oficială Kira." : "Doar de pe pagina oficială Kira."));
        add(ui.group(ui.row("Pagina oficială Kira").sub("github.com/BIV9925/Kira/releases").icon(R.drawable.ic_k_open).open(() -> a.web("https://github.com/BIV9925/Kira/releases"))));
        primary("Importă un pachet", () -> a.pickFile(MainActivity.REQ_PACK));
        add(ui.group(nav(R.drawable.ic_k_lock, "Chei de încredere", "keys").value(String.valueOf(KnowledgePacks.trustedFingerprints(a).size()))));
        if (prev != null) second("Revino la versiunea " + prev.version, () -> a.packAction(true));
        if (p != null) second("Elimină pachetul", () -> a.ask("Elimini pachetul?", "Kira va folosi doar regulile incluse în aplicație. Îl poți importa din nou oricând.", "Elimină", () -> a.packAction(false)));
        return "Pachete de cunoștințe";
    }

    private String keys() {
        List<Ui.Row> rows = new ArrayList<Ui.Row>();
        for (String f : KnowledgePacks.trustedFingerprints(a)) rows.add(ui.row(KnowledgePacks.shortFp(f)).icon(R.drawable.ic_k_lock).detail(f));
        if (rows.isEmpty()) add(ui.state("Nicio cheie", Ui.TEXT, "Fără o cheie de încredere, niciun pachet nu poate fi instalat. La primul import, Kira îți arată amprenta cheii și te întreabă."));
        else add(ui.group(rows));
        if (prefs().contains("pack_keys")) second("Uită cheile adăugate de mine", () -> { KnowledgePacks.forgetUserKeys(a); a.toast("Cheile adăugate de tine au fost șterse."); a.rerender(); });
        return "Chei de încredere";
    }

    private String safeBrowsing() {
        final boolean[] on = {prefs().getBoolean("online_sb", false)};
        final EditText[] key = new EditText[1];
        add(ui.group(ui.row("Verificare online").sub("Linkul nu este trimis").toggle(on[0], (s, now) -> {
            on[0] = now;
            prefs().edit().putBoolean("online_sb", now).apply();
            if (now && key[0].getText().toString().trim().isEmpty()) a.toast("Lipește și cheia, apoi apasă Salvează.");
        })));
        key[0] = field("key_sb", "Cheie Safe Browsing", "Lipește cheia aici", Prefs.safeBrowsingKey(a), true);
        add(ui.group(ui.row("De unde iau cheia?").sub("console.cloud.google.com").icon(R.drawable.ic_k_open).open(() -> a.web("https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com"))));
        primary("Salvează și verifică cheia", () -> a.saveSafeBrowsing(on[0], key[0].getText().toString().trim()));
        return "Linkuri, cu Google";
    }

    private String virusTotal() {
        final EditText key = field("key_vt", "Cheie VirusTotal", "Lipește cheia aici", Prefs.virusTotalKey(a), true);
        add(ui.group(ui.row("De unde iau cheia?").sub("virustotal.com, cu cont gratuit").icon(R.drawable.ic_k_open).open(() -> a.web("https://www.virustotal.com/gui/my-apikey"))));
        primary("Salvează", () -> { prefs().edit().putString("vt_key", key.getText().toString().trim()).apply(); a.toast("Salvat."); });
        return "VirusTotal";
    }

    private String privacySettings() {
        add(ui.group(ui.row("Mod offline").sub("Kira nu se conectează deloc").toggle(Prefs.offline(a), (s, on) -> {
            prefs().edit().putBoolean("offline_mode", on).apply();
            KiraJobService.schedule(a);
            a.toast(on ? "Fără actualizări, Safe Browsing, VirusTotal sau „Află destinația”." : "Mod offline oprit.");
        })));
        add(ui.group(nav(R.drawable.ic_k_open, "Ce a trimis Kira pe internet", "log").sub("Jurnal păstrat pe telefon"), nav(R.drawable.ic_k_clock, "Istoric", "hist")));
        return "Confidențialitate și internet";
    }

    private String log() {
        add(selectable(NetLog.text(a)));
        second("Șterge jurnalul", () -> { NetLog.clear(a); a.rerender(); });
        return "Ce a trimis Kira";
    }

    private String history() {
        List<History.Entry> l = History.list(a, 500);
        if (l.isEmpty()) { add(ui.state("Nimic încă", Ui.TEXT, "Aici apar scanările și detecțiile.")); return "Istoric"; }
        List<Ui.Row> rows = new ArrayList<Ui.Row>();
        for (int i = 0; i < l.size() && i < listLimit; i++) {
            History.Entry e = l.get(i);
            String low = String.valueOf(e.title).toLowerCase(Locale.ROOT);
            int c = History.DETECTION.equals(e.type) || low.contains("malware") || String.valueOf(e.title).contains("Suspect") ? Ui.RED : History.VANISHED.equals(e.type) ? Ui.AMBER : Ui.MUTED;
            int ic = History.SCAN.equals(e.type) ? R.drawable.ic_k_shield : History.UPDATE.equals(e.type) ? R.drawable.ic_k_down : History.ACTION.equals(e.type) ? R.drawable.ic_k_lock : R.drawable.ic_k_file;
            String more = (e.detail == null ? "" : e.detail) + (e.source == null || e.source.isEmpty() ? "" : "\nSursa: " + e.source);
            rows.add(ui.row(e.title).sub(when(e.time), c).icon(ic, c == Ui.MUTED ? Ui.ICON : c).detail(more.trim().isEmpty() ? null : more.trim()));
        }
        add(ui.group(rows));
        more(l.size());
        second("Șterge istoricul", () -> a.ask("Ștergi istoricul?", "Scanările și detecțiile vechi nu vor mai apărea aici.", "Șterge", () ->
            Workers.MISC.execute(() -> { History.clear(a); a.ui(a::rerender); })));
        return "Istoric";
    }

    private String pro() {
        boolean usage = NetworkUsage.hasAccess(a);
        add(ui.group(pref("pro_mode", Prefs.pro(a), "Mod Pro", "Detalii tehnice peste tot"),
            ui.row("Domenii per aplicație").sub(Prefs.dnsPerApp(a) && !WebFilterVpn.isRunning() ? "Pornește filtrul web ca să se umple jurnalul" : "Cere filtrul web pornit").toggle(Prefs.dnsPerApp(a), (s, on) -> {
                if (!on) { prefs().edit().putBoolean("dns_per_app", false).apply(); WebFilterVpn.settingsChanged(a); return; }
                if (Prefs.dnsPerApp(a)) return;
                s.setChecked(false);   // turned on only after the question
                a.ask("Domenii per aplicație", "Cât timp filtrul web Kira e pornit, Kira notează ce site-uri caută fiecare aplicație.\n\n"
                    + "• Doar numele site-urilor și de câte ori, nu ce trimite aplicația.\n• Se păstrează 7 zile, doar pe telefon. Le poți șterge oricând.\n"
                    + "• Android permite un singur VPN, deci nu merge în același timp cu NordVPN.\n• Necesită Android 10 sau mai nou.", "Pornește", () -> {
                        prefs().edit().putBoolean("dns_per_app", true).apply();
                        WebFilterVpn.settingsChanged(a);
                        a.rerender();
                    });
            })));
        add(ui.group(usage ? ui.row("Date trimise de fiecare aplicație").sub("Acces permis", Ui.GREEN).icon(R.drawable.ic_k_check, Ui.GREEN)
                : ui.row("Permite datele de utilizare").sub("Cât trimite fiecare aplicație").icon(R.drawable.ic_k_plus).open(() -> a.ask("Acces la datele de utilizare",
                    "Kira citește câți octeți a trimis și a primit fiecare aplicație. Rămân doar pe telefon.\n\nPe pagina următoare, caută Kira în listă și activează accesul.", "Accept", () -> {
                    try { a.startActivity(NetworkUsage.settingsIntent(a)); } catch (Exception e) { a.startActivity(new Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)); }
                })),
            !Prefs.dnsPerApp(a) && DnsLog.get(a).isEmpty() ? null : ui.row("Șterge jurnalul de domenii").icon(R.drawable.ic_k_bin).open(() -> { DnsLog.get(a).clear(); a.toast("Jurnal șters."); a.rerender(); })));
        return "Kira Pro";
    }

    private String about() {
        long[] st = a.stats();
        add(ui.group(ui.row("Versiune").value(BuildInfo.versionName(a)), ui.row("Preț").value("Gratuită"),
            nav(R.drawable.ic_k_down, "Semnături", "lists").value(st == null ? "…" : n(st[0] + st[5])),
            ui.row("Model AI pentru mesaje").sub("Română și engleză, doar pe telefon"),
            ui.row("Politica de confidențialitate").sub("Pe pagina oficială Kira").icon(R.drawable.ic_k_open).open(() -> a.web("https://github.com/BIV9925/Kira/blob/main/PRIVACY.md")),
            ui.row("Codul sursă").sub("github.com/BIV9925/Kira").icon(R.drawable.ic_k_open).open(() -> a.web("https://github.com/BIV9925/Kira"))));
        return "Despre Kira";
    }
}
