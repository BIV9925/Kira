package com.kira.mobile;

import android.content.Context;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.InputStreamReader;
import java.net.IDN;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * URL intelligence + phishing engine. Everything here is local; the message text is never stored or sent.
 * The optional Safe Browsing check (see {@link SafeBrowsing}) only sends 4-byte hash prefixes.
 */
public final class LinkAnalyzer {
    private static final Pattern URL_FINDER = Pattern.compile(
        "(?i)\\b((?:https?://|www\\.)[^\\s<>\"'`]+|(?:[a-z0-9\\u00a1-\\uffff](?:[a-z0-9\\u00a1-\\uffff-]{0,61}[a-z0-9\\u00a1-\\uffff])?\\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})(?:/[^\\s<>\"'`]*)?)");
    private static final Set<String> FILE_SUFFIXES = set("jpg", "jpeg", "png", "gif", "pdf", "doc", "docx", "txt", "mp3", "mp4", "zip", "html", "js", "json", "xml", "csv", "webp", "heic");
    private static final Set<String> RISKY_TLDS = set("zip", "mov", "top", "xyz", "click", "icu", "cfd", "sbs", "rest", "monster", "buzz", "cyou",
        "quest", "bond", "lol", "tk", "ml", "ga", "cf", "gq", "shop", "online", "site", "live", "support", "help", "loan", "win", "vip", "work", "fit");
    /** Public suffixes with two parts, plus free hosting platforms where anyone can create a subdomain. */
    private static final Set<String> MULTI_SUFFIX = set("co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.nz", "co.jp", "com.br",
        "com.tr", "com.cn", "co.in", "co.za", "com.mx", "com.ar", "com.ro", "org.ro", "info.ro", "co.il", "com.ua", "com.pl", "co.kr",
        "github.io", "gitlab.io", "blogspot.com", "firebaseapp.com", "web.app", "netlify.app", "vercel.app", "pages.dev", "workers.dev",
        "herokuapp.com", "glitch.me", "repl.co", "weebly.com", "wixsite.com", "000webhostapp.com", "azurewebsites.net", "appspot.com",
        "ngrok.io", "ngrok-free.app", "trycloudflare.com", "duckdns.org", "r2.dev", "sites.google.com", "s3.amazonaws.com", "translate.goog");
    private static final Set<String> FREE_HOSTING = set("github.io", "gitlab.io", "blogspot.com", "firebaseapp.com", "web.app", "netlify.app",
        "vercel.app", "pages.dev", "workers.dev", "herokuapp.com", "glitch.me", "repl.co", "weebly.com", "wixsite.com", "000webhostapp.com",
        "azurewebsites.net", "appspot.com", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "duckdns.org", "r2.dev");
    private static final String[] CREDENTIAL_WORDS = {"login", "logon", "signin", "sign-in", "verify", "verificare", "validare", "update", "actualizare",
        "secure", "security", "securitate", "account", "confirm", "confirmare", "unlock", "deblocare", "suspend", "suspendat", "invoice", "factura",
        "wallet", "password", "parola", "auth", "plata", "payment", "pay", "colet", "livrare", "awb", "refund", "rambursare", "taxa", "vamal", "card", "otp", "pin", "anulare", "cont"};
    private static final Set<String> REDIRECT_KEYS = set("url", "u", "redirect", "redirect_uri", "redirect_url", "redir", "next", "target", "dest",
        "destination", "link", "goto", "go", "to", "out", "r", "continue", "return", "returnurl", "return_url", "q", "site", "forward", "ref");

    /** brand alias -> official registrable domains. Aliases of 2-3 letters only match whole tokens. */
    private static final Map<String, String[]> BRANDS = new LinkedHashMap<String, String[]>();
    static {
        brand("paypal", "paypal.com", "paypal.me");
        brand("revolut", "revolut.com", "revolut.me");
        brand("ing", "ing.ro", "ing.com", "ing.de", "ing.nl", "ing.be");
        brand("homebank", "ing.ro");
        brand("bt,bancatransilvania,btpay,bt24", "bancatransilvania.ro", "bt.ro", "btrl.ro");
        brand("bcr,georgeapp", "bcr.ro");
        brand("brd,mybrd", "brd.ro");
        brand("raiffeisen,smartmobile", "raiffeisen.ro", "raiffeisen.at", "rbinternational.com");
        brand("cec,cecbank", "cec.ro", "cecbank.ro");
        brand("unicredit", "unicredit.ro", "unicredit.it", "unicreditgroup.eu");
        brand("garanti,garantibbva", "garantibbva.ro");
        brand("librabank", "librabank.ro", "libra.ro");
        brand("anaf", "anaf.ro");
        brand("ghiseul", "ghiseul.ro");
        brand("posta,postaromana", "posta-romana.ro", "postaromana.ro");
        brand("fancourier", "fancourier.ro", "fancourier.com");
        brand("sameday,easybox", "sameday.ro");
        brand("cargus", "cargus.ro");
        brand("emag", "emag.ro", "emag.bg", "emag.hu");
        brand("olx", "olx.ro", "olx.com", "olx.pl", "olx.bg", "olx.pt", "olx.ua");
        brand("orange", "orange.ro", "orange.com", "orange.fr", "oran.ge");
        brand("vodafone", "vodafone.ro", "vodafone.com", "vodafone.de");
        brand("digimobil", "digi.ro", "digimobil.ro");
        brand("telekom", "telekom.ro", "telekom.com", "telekom.de");
        brand("google,gmail", "google.com", "google.ro", "gmail.com", "youtube.com", "goo.gl", "g.co", "googleusercontent.com");
        brand("apple,icloud,itunes", "apple.com", "icloud.com");
        brand("microsoft,outlook,office365,hotmail", "microsoft.com", "outlook.com", "live.com", "office.com", "hotmail.com", "microsoftonline.com");
        brand("amazon", "amazon.com", "amazon.de", "amazon.co.uk", "amazon.fr", "amazon.it", "amazon.es");
        brand("netflix", "netflix.com");
        brand("facebook", "facebook.com", "fb.com", "meta.com", "messenger.com");
        brand("instagram", "instagram.com");
        brand("whatsapp", "whatsapp.com", "whatsapp.net", "wa.me");
        brand("dhl", "dhl.com", "dhl.ro", "dhl.de");
        brand("fedex", "fedex.com");
        brand("binance", "binance.com");
        brand("coinbase", "coinbase.com");
        brand("steamcommunity", "steampowered.com", "steamcommunity.com");
        brand("tiktok", "tiktok.com");
        brand("altex", "altex.ro");
    }

    private static void brand(String aliases, String... domains) { for (String a : aliases.split(",")) BRANDS.put(a, domains); }

    private static final Map<Character, Character> CONFUSABLE = new HashMap<Character, Character>();
    static {
        String from = "аеорсухіјӏԁѕɡοανρικтмвнℓıɩ";
        String to =   "aeopcyxijldsgoavpiktmbhlii";
        for (int i = 0; i < from.length(); i++) CONFUSABLE.put(from.charAt(i), to.charAt(i));
    }

    /** Hard limit for the optional online check, DNS lookup included (HttpURLConnection timeouts do not cover DNS). */
    static final long ONLINE_DEADLINE_MS = 8000;

    private final Context context;
    private final KiraDatabase db;
    private final Set<String> trusted = new HashSet<String>();
    private final Set<String> shorteners = new HashSet<String>();

    public LinkAnalyzer(Context c) {
        context = c.getApplicationContext();
        db = KiraDatabase.get(context);
        load("lists/trusted_domains.txt", trusted);
        load("lists/shorteners.txt", shorteners);
        for (String[] ds : BRANDS.values()) trusted.addAll(Arrays.asList(ds));
    }

    /** Test constructor: no Android context, no database. */
    LinkAnalyzer(java.io.File assetsDir) {
        context = null; db = null;
        loadFile(new java.io.File(assetsDir, "lists/trusted_domains.txt"), trusted);
        loadFile(new java.io.File(assetsDir, "lists/shorteners.txt"), shorteners);
        for (String[] ds : BRANDS.values()) trusted.addAll(Arrays.asList(ds));
    }

    private static void loadFile(java.io.File f, Set<String> out) {
        try (BufferedReader r = new BufferedReader(new InputStreamReader(new java.io.FileInputStream(f), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) { line = line.trim().toLowerCase(Locale.ROOT); if (!line.isEmpty() && !line.startsWith("#")) out.add(line); }
        } catch (Exception ignored) {}
    }

    private void load(String asset, Set<String> out) {
        try (BufferedReader r = new BufferedReader(new InputStreamReader(context.getAssets().open(asset), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) {
                line = line.trim().toLowerCase(Locale.ROOT);
                if (!line.isEmpty() && !line.startsWith("#")) out.add(line);
            }
        } catch (Exception ignored) {}
    }

    // =================================================================== message analysis

    // 2.1.6: contextual message engine. Words alone no longer decide: Kira looks at WHO asks WHAT
    // (a request for a code vs. a warning not to share it), at known scam scripts, and combines independent signs.
    // All patterns work on lower-case text without Romanian diacritics (ă→a, ș→s, ț→t, î/â→i/a).

    /** Verbs that ask the reader to hand something over. */
    private static final String ASK = "(?:trimite(?:-?mi|-?ne|ti|-?l|-?mi-?l)?|trimiteti|retrimite|redirectioneaza|forward(?:eaza)?|da-?mi|dati-?mi|"
        + "spune-?mi|spuneti-?mi|zi-?mi|comunica(?:ti|-?mi)?|dicteaza|transmite(?:ti|-?mi)?|introdu(?:ceti|ce)?|completeaza|completati|tasteaza|"
        + "confirma(?:ti)?|scrie-?mi|raspunde(?:ti)? cu|mi-?l (?:trimiti|dai|spui|poti trimite)|il (?:trimiti|dai)|poti sa mi-?l|imi poti (?:trimite|da|spune)|"
        + "am nevoie de|furnizeaza|furnizati|valideaza|validati|verifica(?:ti)? (?:prin|cu))";
    /** What a scammer wants: one-time codes, PINs, passwords, card data. */
    private static final String SECRET = "(?:cod(?:ul|urile)?(?: de (?:verificare|confirmare|activare|securitate|acces|autentificare|\\d|sase|6)| primit| sms| otp| whatsapp| din sms)?|"
        + "otp|pin(?:-?ul)?|cvv|cvc|parola|parolei|datele (?:cardului|de card|bancare|de logare|de autentificare)|numarul (?:de )?card(?:ului)?|"
        + "cele \\d+ cifre|cifrele (?:de pe|din)|codul de pe spatele cardului|seed|fraza de recuperare)";
    private static final Pattern ASK_SECRET = Pattern.compile("\\b" + ASK + "\\b.{0,45}?\\b" + SECRET + "|\\b" + SECRET + "\\b.{0,30}?\\b(?:mi-?l|il|ni-?l) (?:trimiti|dai|spui|poti trimite)|\\b" + SECRET + "\\b[^.?!]{0,30}\\?");
    /** A warning not to share: "Nu divulga nimanui codul", "Nu vă vom cere niciodată PIN-ul". */
    private static final Pattern PROTECTIVE = Pattern.compile("\\b(?:nu|niciodata|nici ?o data)\\b.{0,25}?\\b(?:divulg|comunic|spune|spui|da\\b|dati|trimite|transmite|ofer|furniz|"
        + "solicit|cere|cerem|vom cere|vor cere|introdu|share|impartas)|\\bnimanui\\b|\\bnu (?:il|o|le) (?:comunicati|divulgati|spuneti|dati)|\\bpastreaza(?:ti)? (?:secret|confidential)"
        + "|\\b(?:do not|don'?t|never)\\b.{0,20}?\\b(?:share|give|send|tell|forward)|\\banyone\\b.{0,20}?\\b(?:asks?|asking)\\b");
    /** Messages that GIVE a code (normal SMS from a bank/app): "Codul tau ... este 482913". */
    private static final Pattern GIVES_CODE = Pattern.compile("\\b(?:cod(?:ul)?|code|otp|parola unica)\\b[^.]{0,40}?(?:este|e|is|:|=)\\s*[a-z]?-?(?:\\d{4,8}|\\d{3}[- ]\\d{3})\\b|\\b\\d{4,8}\\s+(?:este|e) (?:codul|parola)");

    private static final class Sign {
        final String text; final int points; final boolean strong;
        Sign(String text, int points, boolean strong) { this.text = text; this.points = points; this.strong = strong; }
    }

    private static final Pattern[] TAKEOVER = {
        // "ți-am trimis un cod din greșeală, mi-l poți da?"
        Pattern.compile("\\b(?:din greseala|gresit|eronat|accidental)\\b.{0,60}?\\bcod|\\bcod\\w*\\b.{0,60}?\\b(?:din greseala|gresit|eronat|accidental)\\b|\\b(?:ti|v)-?am trimis\\b.{0,30}?\\bcod"),
        // the 6-digit code of WhatsApp/Telegram/Facebook/Google asked by someone
        Pattern.compile("\\b(?:whatsapp|telegram|facebook|instagram|gmail|google|signal|messenger|tiktok)\\b.{0,60}?\\bcod|\\bcod\\w*\\b.{0,60}?\\b(?:whatsapp|telegram|facebook|instagram|signal)\\b"),
        // votes and contests used to steal accounts
        Pattern.compile("\\bvot(?:eaza|eaza-?ma|ati|ul|ez|a)?\\b.{0,80}?\\bcod|\\bcod\\w*\\b.{0,80}?\\bvot"),
    };
    /** GSM codes that forward calls to another number (used to steal WhatsApp/Telegram voice verification). */
    private static final Pattern CALL_FORWARD = Pattern.compile("(?:^|[^0-9*#])\\*\\*?(?:21|61|62|67|004|002)\\*\\s*\\+?\\d");
    private static final Pattern DIAL = Pattern.compile("\\b(?:formeaza|formati|tasteaza|tastati|suna|sunati|apeleaza|apelati|compune|introdu)\\b");

    /** Local analysis of a pasted SMS / WhatsApp / e-mail text. Returns null if the text has nothing worth saying. */
    public Verdict analyzeMessage(String text, int linkCount) {
        if (text == null || text.trim().length() < 12) return null;
        String t = " " + plain(text) + " ";
        List<String> sentences = new ArrayList<String>();
        for (String sn : t.split("(?<=[.!?\\n])\\s+|\\n+")) if (!sn.trim().isEmpty()) sentences.add(" " + sn.trim() + " ");

        // protective sentences ("nu divulga nimanui codul") are not requests, whatever words they contain
        boolean protective = false;
        StringBuilder askable = new StringBuilder();
        for (String sn : sentences) {
            if (!PROTECTIVE.matcher(sn).find()) { askable.append(sn).append(' '); continue; }
            // only the warning part is set aside: "nu spune nimanui, dar trimite-mi codul" still asks for the code
            for (String clause : sn.split(",|;|:|\\s-\\s|\\b(?:dar|insa|ci|si|iar|apoi)\\b")) {
                if (PROTECTIVE.matcher(clause).find()) protective = true;
                else askable.append(' ').append(clause).append(' ');
            }
            askable.append(". ");
        }
        String a = askable.toString();
        boolean givesCode = GIVES_CODE.matcher(t).find();

        List<Sign> signs = new ArrayList<Sign>();
        boolean asksSecret = ASK_SECRET.matcher(a).find();
        boolean takeover = false;
        for (Pattern p : TAKEOVER) if (p.matcher(a).find()) { takeover = true; break; }
        if (takeover && (asksSecret || a.contains("cod") && a.matches("(?s).*\\b(?:trimit|da-?mi|spune|mi-?l|il poti|poti sa)\\w*.*")))
            signs.add(new Sign("tentativă de furt de cont: ți se cere un cod de verificare „trimis din greșeală”, pentru vot sau pentru WhatsApp/Telegram. "
                + "Codul acela este cheia contului TĂU; cine îl primește îți preia contul.", 85, true));
        else if (asksSecret)
            signs.add(new Sign("ți se cere un cod, PIN, parolă sau date de card. Nicio bancă, firmă sau prieten real nu are nevoie de ele.", 70, true));
        else if (takeover && !givesCode)
            signs.add(new Sign("vorbește despre codul unui cont (WhatsApp, vot, „din greșeală”), un scenariu folosit des pentru furt de conturi", 30, false));
        if (CALL_FORWARD.matcher(t).find() && DIAL.matcher(t).find() || CALL_FORWARD.matcher(t).find() && asksSecret)
            signs.add(new Sign("îți cere să formezi un cod care redirecționează apelurile tale către alt număr (ex. **21*…). "
                + "Așa sunt furate conturile WhatsApp și codurile bancare primite prin apel.", 85, true));

        if (has(a, "\\b(?:cont|contul|card|cardul|aplicatia)\\b.{0,35}?\\b(?:a fost |este |va fi |o sa fie )?(?:blocat|suspendat|restrictionat|dezactivat|inchis|anulat)")
            || has(a, "\\b(?:va fi|o sa fie) (?:blocat|suspendat|inchis|dezactivat|anulat)"))
            signs.add(new Sign("amenință cu blocarea contului sau a cardului", 30, false));
        if (has(a, "\\b(?:colet|coletul|pachet|livrare|awb|curier|expedier)\\w*\\b") && has(a, "\\b(?:tax[ae]|achit|plat[aei]|plateste|platiti|suma|ron|lei|eur|vama|vamal|adresa (?:incompleta|gresita))"))
            signs.add(new Sign("colet reținut sau taxă de livrare de plătit", 35, false));
        if (has(a, "\\b(?:ati castigat|ai castigat|castigator|castigatoare|premiu|premiul|extragere|voucher|card cadou|iphone gratuit|bonus de)"))
            signs.add(new Sign("premiu sau câștig neașteptat", 30, false));
        if (has(a, "\\b(?:profit garantat|castig garantat|randament garantat|dubleaza|dublezi|investitie sigura|fara risc)"))
            signs.add(new Sign("promite profit garantat", 40, false));
        else if (has(a, "\\b(?:crypto|bitcoin|trading|investitie|investitii|randament)\\b"))
            signs.add(new Sign("investiții / crypto", 10, false));
        if (has(a, "\\b(?:numar nou|numarul nou|mi s-?a stricat telefonul|telefonul mi s-?a stricat|am schimbat numarul|scrie-?mi pe numarul)"))
            signs.add(new Sign("„am număr nou”: escrocii se dau drept rude sau prieteni", 35, false));
        if (has(a, "\\b(?:am nevoie (?:urgent )?de bani|imprumut(?:a|ati)?-?mi|trimite-?mi (?:niste )?bani|fa-?mi un transfer|plateste-?mi|o factura urgenta)"))
            signs.add(new Sign("cere bani sau un transfer", 40, false));
        if (has(a, "\\b(?:actualiz|confirm|verific|reactiv|deblocheaz)\\w* (?:datele|contul|identitatea|cardul)"))
            signs.add(new Sign("îți cere să-ți „confirmi” sau „actualizezi” datele", linkCount > 0 ? 35 : 20, false));
        boolean urgent = has(a, "\\b(?:urgent|imediat|in 24 (?:de )?ore|in 2 ore|in cel mai scurt timp|ultima notificare|ultima zi|ultima sansa|expira (?:azi|astazi|in)|altfel|executare silita|amenda)");
        boolean brand = has(t, "\\b(?:anaf|posta romana|fan ?courier|sameday|cargus|dhl|politia|ing|bcr|brd|revolut|banca transilvania|bt pay|cec bank|raiffeisen|unicredit|whatsapp|netflix|emag|olx)\\b");

        // weak signs only count next to a real one
        boolean anyReal = !signs.isEmpty();
        if (urgent) signs.add(new Sign("presiune de timp (urgent, ultima notificare, altfel…)", anyReal ? 15 : 5, false));
        if (linkCount > 0 && anyReal) signs.add(new Sign("conține un link pe care ești împins să-l deschizi", 15, false));
        if (brand && anyReal) signs.add(new Sign("folosește numele unei bănci, instituții sau firme", 5, false));

        Verdict v = new Verdict();
        v.combinedScore = true;
        v.target = "Analiza textului mesajului";
        v.detail = "Analizat local, nu a fost salvat.";
        v.certainty = "estimare locală Kira (după conținutul textului, nu după expeditor)";
        boolean strong = false; int realCount = 0;
        for (Sign sg : signs) { if (sg.strong) strong = true; if (sg.points >= 20) realCount++; }
        int score = 0;
        for (Sign sg : signs) score = Math.round(100f - (100f - score) * (100f - sg.points) / 100f);

        if (signs.isEmpty() || score < 20) {
            // nothing worrying: say so only when the text talks about codes or banks, so the user knows Kira looked
            if (!(protective || givesCode || brand || has(t, "\\bcod|\\bcard\\b|\\bbanca\\b"))) return null;
            v.level = Verdict.Level.CLEAN;
            v.reasons.add("Nu am găsit semne de înșelătorie în text: nu cere coduri, bani sau date.");
            if (protective) v.reasons.add("Conține un avertisment corect (de ex. „nu divulga nimănui codul”), tipic pentru mesajele reale ale băncilor.");
            if (givesCode) v.reasons.add("Îți dă un cod (nu ți-l cere). Folosește-l doar dacă tu ai cerut acum acel cod și nu-l spune nimănui.");
            v.reasons.add("Lipsa semnelor nu dovedește că mesajul e real. Dacă ai dubii, sună la numărul oficial de pe card sau din aplicație.");
            return v;
        }
        StringBuilder list = new StringBuilder();
        for (Sign sg : signs) if (sg.points >= 10 || strong) { if (list.length() > 0) list.append("; "); list.append(sg.text); }
        // suspect = one strong sign, or independent signs that together pass 40 (a link counts as one when it is pushed)
        Verdict.Level lvl = strong || (score >= 40 && (realCount >= 2 || (realCount >= 1 && linkCount > 0))) ? Verdict.Level.SUSPICIOUS : Verdict.Level.INFO;
        for (Sign sg : signs) v.add(lvl == Verdict.Level.SUSPICIOUS && sg.strong ? Verdict.Level.SUSPICIOUS : Verdict.Level.INFO, sg.points, null);
        v.level = lvl;
        v.reasons.add((lvl == Verdict.Level.SUSPICIOUS ? "Mesajul are tiparul unei înșelătorii: " : "Semne de atenție în text: ") + list + ".");
        if (protective && !strong) v.reasons.add("Mesajul conține și un avertisment de tipul „nu divulga codul”, ceea ce apare des în mesajele reale.");
        if (strong || lvl == Verdict.Level.SUSPICIOUS)
            v.reasons.add("Băncile, ANAF, firmele de curierat și WhatsApp nu cer niciodată prin mesaj coduri, PIN sau date de card. Nu răspunde și nu da codul nimănui.");
        return v;
    }

    private static boolean has(String text, String regex) { return Pattern.compile(regex).matcher(text).find(); }

    /** Lower case, Romanian diacritics removed (both comma and cedilla forms), spaces collapsed. */
    static String plain(String s) {
        String n = Normalizer.normalize(s.toLowerCase(Locale.ROOT), Normalizer.Form.NFD).replaceAll("\\p{M}", "");
        n = n.replace('ș', 's').replace('ş', 's').replace('ț', 't').replace('ţ', 't').replace('’', '\'').replace('‘', '\'');
        return n.replaceAll("[ \\t\\u00a0]+", " ");
    }

    /** Extracts every link from a message or pasted text. */
    public static List<String> extractUrls(CharSequence text) {
        Set<String> out = new LinkedHashSet<String>();
        if (text == null) return new ArrayList<String>();
        Matcher m = URL_FINDER.matcher(text);
        while (m.find()) {
            String u = m.group(1);
            while (!u.isEmpty() && ".,;:!?)]}>'\"".indexOf(u.charAt(u.length() - 1)) >= 0) u = u.substring(0, u.length() - 1);
            String low = u.toLowerCase(Locale.ROOT);
            if (!low.startsWith("http") && !low.startsWith("www.")) {
                String host = low.replaceAll("/.*$", "");
                String tld = host.substring(host.lastIndexOf('.') + 1);
                if (FILE_SUFFIXES.contains(tld) || tld.length() < 2 || host.matches("[0-9.]+")) continue;
            }
            out.add(u);
            if (out.size() >= 20) break;
        }
        return new ArrayList<String>(out);
    }

    // =================================================================== URL analysis

    public Verdict analyze(String raw, boolean allowOnline) { return analyze(raw, allowOnline, 0); }

    private Verdict analyze(String raw, boolean allowOnline, int depth) {
        Verdict v = new Verdict();
        v.combinedScore = true;
        v.target = raw == null ? "" : raw.trim();
        ParsedUrl u = ParsedUrl.parse(v.target);
        if (u == null) {
            v.add(Verdict.Level.INFO, 30, "Nu pare o adresă web validă.");
            return v;
        }
        v.detail = u.host;
        if (u.scheme.equals("data") || u.scheme.equals("javascript")) {
            v.add(Verdict.Level.SUSPICIOUS, 70, "Linkul conține direct cod sau o pagină ascunsă („" + u.scheme + ":”), metodă folosită pentru formulare false.");
            return v;
        }
        String host = u.host;
        String reg = registrable(host);
        String sub = host.length() > reg.length() ? host.substring(0, host.length() - reg.length() - 1) : "";
        boolean noDomain = u.ipv4 != null || u.ipv6 || u.localName;
        boolean official = !noDomain && isTrusted(host);
        boolean confirmed = false, phish = false;

        // ---- 1. local threat database
        Set<String> cats = noDomain || db == null ? new HashSet<String>() : db.domainCategories(host);
        if (cats.contains("threat")) { confirmed = true; v.add(Verdict.Level.MALWARE, 100, "Domeniul este în baza locală de site-uri periculoase (malware / phishing)."); v.src(KiraDatabase.sourceName(db.domainSource(host, "threat"))); }
        if (cats.contains("scam")) { confirmed = true; v.add(Verdict.Level.MALWARE, 90, "Domeniul este în baza locală de magazine false / înșelătorii."); v.src(KiraDatabase.sourceName(db.domainSource(host, "scam"))); }
        if (cats.contains("adult") && Prefs.filterAdult(context)) v.src(KiraDatabase.sourceName("feed:adult"));
        if (cats.contains("gambling") && Prefs.filterGambling(context)) v.src(KiraDatabase.sourceName("feed:gambling"));
        if (cats.contains("adult") && Prefs.filterAdult(context)) v.add(Verdict.Level.SUSPICIOUS, 60, "Site pentru adulți (filtru activat de tine).");
        if (cats.contains("gambling") && Prefs.filterGambling(context)) v.add(Verdict.Level.SUSPICIOUS, 60, "Site de jocuri de noroc (filtru activat de tine).");

        // ---- 2. address tricks
        if (u.userinfo != null) {
            phish = true;
            v.add(Verdict.Level.SUSPICIOUS, 65, "Truc cu „@”: „" + u.userinfo + "” e doar decor; site-ul real este " + host + ".");
        }
        if (noDomain) addIpFindings(v, u);
        if (u.encodedHost) v.add(Verdict.Level.SUSPICIOUS, 50, "Numele site-ului este ascuns prin codificare (%xx)" + (u.doubleEncoded ? ", chiar de două ori" : "") + ".");
        if (u.doubleEncoded && !u.encodedHost)
            v.add(Verdict.Level.SUSPICIOUS, 40, "Codificare dublă (%25…): adresa este ascunsă de două ori, truc folosit ca să păcălească filtrele. Decodat: „"
                + abbreviate(u.decodedPath, 50) + "”.");
        else if (u.queryDoubleEncoded && u.nestedUrls.isEmpty())
            v.add(Verdict.Level.INFO, 10, "Parametrii adresei sunt codificați de două ori (%25…).");
        if (u.unicodeEscaped)
            v.add(Verdict.Level.SUSPICIOUS, 40, "Codificare „%u” nestandard: browserele n-o folosesc, apare aproape doar în încercări de a ascunde textul.");
        if (u.port > 0 && u.port != 80 && u.port != 443) v.add(Verdict.Level.INFO, 10, "Folosește un port neobișnuit (" + u.port + ").");

        // ---- 3. Unicode look-alikes (homographs)
        String unicodeHost = u.unicodeHost;
        if (!unicodeHost.equals(host) || host.contains("xn--")) {
            String skeleton = skeleton(unicodeHost);
            String imitated = null;
            for (String label : skeleton.split("[.-]")) if (label.length() >= 3 && BRANDS.containsKey(label)) { imitated = officialOf(label); break; }
            if (imitated == null) for (String t : trusted) if (skeleton.equals(t) || skeleton.endsWith("." + t)) { imitated = t; break; }
            if (imitated != null) phish = true;
            if (imitated != null)
                v.add(Verdict.Level.SUSPICIOUS, 80, "Litere false: „" + unicodeHost + "” imită „" + imitated + "” folosind caractere din alt alfabet.");
            else if (mixedScripts(unicodeHost))
                v.add(Verdict.Level.SUSPICIOUS, 55, "Domeniul amestecă litere din alfabete diferite (ex. latin + chirilic): „" + unicodeHost + "”.");
            else
                v.add(Verdict.Level.INFO, 10, "Domeniu cu caractere internaționale: " + unicodeHost + ".");
        }

        // ---- 4. brands: deceptive subdomains, look-alikes, brand in path, cheap hosting
        if (!official && !noDomain) {
            String regLabel = reg.contains(".") ? reg.substring(0, reg.indexOf('.')) : reg;
            List<String> credWords = credentialWords(host + " " + u.decodedPath + (u.nestedUrls.isEmpty() ? " " + u.decodedQuery : ""));
            String inSub = null, inReg = null, looksLike = null;
            for (String tok : tokens(sub)) if (BRANDS.containsKey(tok)) { inSub = tok; break; }
            for (String tok : tokens(regLabel)) if (BRANDS.containsKey(tok)) { inReg = tok; break; }
            if (inReg == null) inReg = brandInside(regLabel.replace("-", ""));
            for (String tok : tokens(host)) {
                if (tok.length() < 4 || BRANDS.containsKey(tok)) continue;
                String b = lookalike(tok);
                if (b != null) { looksLike = b + "|" + tok; break; }
            }
            if (inSub != null || looksLike != null || (inReg != null && !credWords.isEmpty())) phish = true;
            if (inSub != null)
                v.add(Verdict.Level.SUSPICIOUS, 60, "Subdomeniu înșelător: „" + inSub + "” apare doar în față; domeniul real este " + reg + ", care NU aparține lui " + inSub + ".");
            if (looksLike != null) {
                String[] p = looksLike.split("\\|");
                v.add(Verdict.Level.SUSPICIOUS, 70, "Imitație: „" + p[1] + "” seamănă cu „" + p[0] + "”, dar nu este site-ul oficial (" + officialOf(p[0]) + ").");
            }
            if (inReg != null && inSub == null)
                v.add(credWords.isEmpty() ? Verdict.Level.INFO : Verdict.Level.SUSPICIOUS, credWords.isEmpty() ? 25 : 60,
                    "Folosește numele „" + inReg + "” pe un domeniu care nu este oficial (" + reg + "; oficial: " + officialOf(inReg) + ")"
                        + (credWords.isEmpty() ? "." : ", împreună cu „" + credWords.get(0) + "”."));
            if (inSub == null && inReg == null && looksLike == null) {
                String inPath = null;
                String where = u.nestedUrls.isEmpty() ? u.decodedPath + " " + u.decodedQuery : u.decodedPath;
                for (String tok : tokens(where)) if (tok.length() >= 3 && BRANDS.containsKey(tok)) { inPath = tok; break; }
                if (inPath != null && !credWords.isEmpty()) phish = true;
                if (inPath != null)
                    v.add(credWords.isEmpty() ? Verdict.Level.INFO : Verdict.Level.SUSPICIOUS, credWords.isEmpty() ? 20 : 55,
                        "Numele „" + inPath + "” apare în adresă („" + abbreviate(u.decodedPath, 40) + "”), dar site-ul este " + reg + ", nu " + officialOf(inPath) + ".");
            }
            if (u.encodedPathLetters && !u.doubleEncoded && !u.unicodeEscaped)
                v.add(Verdict.Level.INFO, 15, "Adresa ascunde text prin codificare. Decodat: „" + abbreviate(u.decodedPath, 50) + "”.");
            if (credWords.size() >= 2 && v.riskScore < 40)
                v.add(Verdict.Level.INFO, 15, "Adresa conține cuvinte folosite în phishing („" + credWords.get(0) + "”, „" + credWords.get(1) + "”).");
            String suffix = suffixOf(host);
            if (FREE_HOSTING.contains(suffix))
                v.add(v.riskScore >= 20 ? Verdict.Level.SUSPICIOUS : Verdict.Level.INFO, 20, "Găzduit gratuit pe " + suffix + ": oricine poate crea un astfel de site în câteva minute.");
            String tld = host.substring(host.lastIndexOf('.') + 1);
            if (RISKY_TLDS.contains(tld)) v.add(Verdict.Level.INFO, 15, "Extensia „." + tld + "” este ieftină și folosită des pentru site-uri de unică folosință.");
            if (host.split("\\.").length >= 5) v.add(Verdict.Level.INFO, 10, "Prea multe subdomenii (" + host.split("\\.").length + ").");
            if (countChar(unicodeHost.replace("xn--", ""), '-') >= 3) v.add(Verdict.Level.INFO, 8, "Multe cratime în numele site-ului.");
            if ("http".equals(u.scheme))
                v.add(Verdict.Level.INFO, 5, "Conexiune necriptată (http): nu e un semn de pericol în sine, dar nu introduce aici parole sau date de card.");
            if (u.decodedPath.toLowerCase(Locale.ROOT).matches(".*\\.(apk|xapk|apks)$"))
                v.add(Verdict.Level.SUSPICIOUS, 45, "Linkul descarcă direct o aplicație (APK) din afara magazinului.");
        } else if (noDomain) {
            for (String tok : tokens(u.decodedPath)) if (tok.length() >= 3 && BRANDS.containsKey(tok)) {
                phish = true;
                v.add(Verdict.Level.SUSPICIOUS, 20, "Numele „" + tok + "” apare pe un server fără nume de domeniu."); break;
            }
        }
        if (isShortener(host)) {
            v.shortened = true;
            v.add(Verdict.Level.INFO, 25, "Link scurtat: destinația reală e ascunsă. Apasă „Află destinația”.");
        }

        // ---- 5. redirects hidden in parameters, in the path or after '#' (2.1.6: deeper, with the final destination)
        if (depth < 3) for (int i = 0; i < u.nestedUrls.size(); i++) {
            String nested = u.nestedUrls.get(i), where = u.nestedWhere.get(i);
            Verdict n = analyze(nested, false, depth + 1);
            String dest = n.detail == null || n.detail.isEmpty() ? nested : n.detail;
            String finalDest = n.redirectTo != null ? n.redirectTo : dest;
            if (v.redirectTo == null || n.isThreat()) v.redirectTo = finalDest;
            if ("malware".equals(n.tier)) confirmed = true;
            if (n.isThreat()) v.sources.addAll(n.sources);
            if ("phishing".equals(n.tier)) phish = true;
            String how = "fragment".equals(where) ? " (ascuns după „#”: browserul nu îl trimite, dar pagina îl poate folosi ca să te redirecționeze)"
                : "base64".equals(where) ? " (ascuns prin codare base64)" : "path".equals(where) ? " (lipit în calea adresei)" : "";
            boolean destTrusted = isTrusted(hostOf(finalDest));
            if (n.isThreat()) {
                v.add(n.level, Math.max(50, n.riskScore), "Te trimite către " + finalDest + how + ", care este " + (n.level == Verdict.Level.MALWARE ? "periculos" : "suspect")
                    + (n.reasons.isEmpty() ? "." : ": " + stripLabel(n.reasons.get(0))));
            } else if (official && destTrusted) {
                v.reasons.add("Te trimite către: " + finalDest + how + " (site oficial).");
            } else if (official) {
                // a well-known site used as a springboard ("open redirect"): the address looks trusted, the destination is not
                v.add(Verdict.Level.INFO, 20, "Linkul pare de la " + reg + ", dar te duce la " + finalDest + how + ". Judecă după destinație, nu după începutul linkului.");
            } else {
                v.add(Verdict.Level.INFO, "base64".equals(where) || "fragment".equals(where) ? 25 : 15,
                    "Te trimite către: " + finalDest + how + (destTrusted ? " (site oficial)." : "."));
            }
            if (depth == 0 && i == 0 && !registrable(hostOf(finalDest)).equals(reg))
                v.reasons.add("Domeniul afișat: " + reg + "  →  destinația finală: " + registrable(hostOf(finalDest)) + ".");
        }

        if (official && v.riskScore < 20) v.reasons.add(0, "Domeniu oficial: " + reg + ".");
        if (v.reasons.isEmpty()) v.reasons.add("Nu au fost găsite semne locale de pericol. Asta nu garantează că site-ul este sigur: verifică adresa înainte să introduci date.");

        // ---- 6. optional online prefix check (never for nested calls)
        if (depth == 0 && allowOnline && context != null && Prefs.onlineLinkCheck(context) && v.level != Verdict.Level.MALWARE) {
            try {
                SafeBrowsing.Result r = SafeBrowsing.checkWithDeadline(Prefs.safeBrowsingKey(context), u.normalized, ONLINE_DEADLINE_MS);
                if (r.listed) confirmed = true;
                if (r.listed) { v.add(Verdict.Level.MALWARE, 100, "Google Safe Browsing: site " + SafeBrowsing.threatText(r.threat) + "."); v.src("Google Safe Browsing"); }
                else v.reasons.add("Google Safe Browsing: nu este pe lista de site-uri periculoase" + (r.prefixesSent == 0 ? " (rezultat recent din memoria locală)"
                    : " (s-au trimis doar " + r.prefixesSent + " prefixe de hash, nu linkul)") + ". Atenție: lipsa de pe listă NU dovedește că site-ul e sigur; "
                    + "site-urile noi de phishing apar adesea înainte să fie listate.");
            } catch (java.util.concurrent.TimeoutException e) {
                v.reasons.add("Verificarea online n-a răspuns în " + (ONLINE_DEADLINE_MS / 1000) + " secunde. Rezultatul de mai sus este doar local.");
            } catch (SafeBrowsing.ApiException e) {
                v.reasons.add("Verificarea online nu a reușit: " + e.getMessage() + " Rezultatul de mai sus este doar local.");
            } catch (Exception e) {
                v.reasons.add("Verificarea online nu a reușit. Rezultatul de mai sus este doar local.");
            }
        }
        if (v.level == Verdict.Level.INFO && v.riskScore >= 50) v.level = Verdict.Level.SUSPICIOUS;

        if (v.level != Verdict.Level.CLEAN && !confirmed) v.src(Verdict.SRC_HEURISTIC);
        v.certainty = confirmed ? "confirmat de o listă de amenințări" : "estimare locală Kira (semne de risc, nu o dovadă)";

        // ---- 7. risk tier: confirmed malware > phishing > suspicious address > only unencrypted
        String label = null;
        if (confirmed && v.level == Verdict.Level.MALWARE) { v.tier = "malware"; label = "Amenințare confirmată"; }
        else if (phish && v.isThreat()) { v.tier = "phishing"; label = "Phishing probabil"; }
        else if (v.isThreat()) { v.tier = "suspect"; label = "Adresă suspectă"; }
        else if ("http".equals(u.scheme) && v.riskScore <= 5) v.tier = "http";
        if (label != null && depth == 0 && !v.reasons.isEmpty()) v.reasons.set(0, label + ". " + v.reasons.get(0));
        return v;
    }

    /** Removes the "Phishing probabil. " style label a nested verdict puts in front of its first reason. */
    private static String stripLabel(String r) { return r.replaceFirst("^(Amenințare confirmată|Phishing probabil|Adresă suspectă)\\. ", ""); }

    private static void addIpFindings(Verdict v, ParsedUrl u) {
        String ip = u.ipv4 != null ? u.ipv4 : u.host;
        String cls = u.ipClass == null ? "public" : u.ipClass;
        String where;
        if ("private".equals(cls)) where = "o adresă din rețeaua locală (router, imprimantă, alt aparat din casă sau birou)";
        else if ("linklocal".equals(cls)) where = "o adresă locală auto-configurată, care nu există pe internet";
        else if ("loopback".equals(cls)) where = "chiar telefonul tău";
        else if ("unspecified".equals(cls)) where = "o adresă nulă (0.0.0.0 / ::), folosită în atacuri asupra aplicațiilor locale";
        else if ("reserved".equals(cls)) where = "o adresă rezervată (documentație / teste), care nu există pe internet";
        else where = "un server public de pe internet, fără nume de site";

        if (u.obfuscatedIp) {
            v.add(Verdict.Level.SUSPICIOUS, 70, "Adresă IP ascunsă (scrisă în hexazecimal / octal / zecimal): de fapt este " + ip + ", adică " + where + ".");
        } else if (u.mappedIpv4 != null) {
            v.add(Verdict.Level.SUSPICIOUS, 65, "Adresă IPv6 care ascunde adresa IPv4 " + u.mappedIpv4 + ", adică " + where + ".");
        } else if ("public".equals(cls)) {
            v.add(Verdict.Level.SUSPICIOUS, 50, "Folosește o adresă " + (u.ipv6 ? "IPv6" : "IP") + " publică (" + ip + ") în locul unui nume de site.");
        } else if ("loopback".equals(cls) || "unspecified".equals(cls)) {
            v.add(Verdict.Level.SUSPICIOUS, 45, "Adresa (" + ip + ") duce la " + where + ". Un link primit nu are de ce să trimită aici.");
        } else {
            v.add(Verdict.Level.INFO, 30, "Adresa " + ip + " este " + where + ". Deschide-o doar dacă știi ce este.");
        }
    }

    /** Result of "Află destinația": every address on the way, where it stopped and why. */
    public static final class Resolution {
        public final List<String> hops = new ArrayList<String>();   // hops.get(0) = the link the user gave
        public String finalUrl;
        /** null when a real destination was found; otherwise a Romanian sentence explaining why not. */
        public String problem;
        public boolean reachedLimit;
    }

    static final int MAX_HOPS = 6;
    private static final String RESOLVER_UA = "Kira-LinkCheck/2.1.6 (Android; +https://github.com/BIV9925/Kira)";

    /**
     * "Află destinația": only after the user taps the button. Asks ONLY link-shortening services where the link
     * points (redirects not followed automatically), hop by hop while the next address is also a shortener,
     * at most {@link #MAX_HOPS} hops, never twice the same address. The final website is never contacted:
     * Kira analyses its address locally (and with Safe Browsing prefixes if the user turned that on).
     * 2.1.6: before, a service that answered without a redirect made Kira silently repeat the first analysis.
     */
    public Resolution resolveRedirects(String url) {
        Resolution r = new Resolution();
        String current = url.trim().matches("(?i)^https?://.*") ? url.trim() : "https://" + url.trim();
        r.hops.add(current);
        Set<String> seen = new HashSet<String>();
        for (int hop = 0; ; hop++) {
            ParsedUrl u = ParsedUrl.parse(current);
            if (u == null) { r.problem = "Adresa primită nu este validă: " + abbreviate(current, 80) + "."; break; }
            if (!isShortener(u.host)) break;                          // reached a real site: do not contact it
            if (hop >= MAX_HOPS) { r.reachedLimit = true; r.problem = "Linkul trece prin prea multe servicii de scurtare (peste " + MAX_HOPS + "), semn de ascundere intenționată. Kira s-a oprit aici."; break; }
            if (!seen.add(current.toLowerCase(Locale.ROOT))) { r.problem = "Linkul se învârte în cerc (redirecționare în buclă)."; break; }
            String next;
            try { next = askShortener(current); }
            catch (java.net.UnknownHostException e) { r.problem = "Serviciul " + u.host + " nu a putut fi găsit (fără internet sau DNS blocat, de ex. de VPN)."; break; }
            catch (java.net.SocketTimeoutException e) { r.problem = "Serviciul " + u.host + " nu a răspuns la timp."; break; }
            catch (Exception e) { r.problem = "Nu am putut întreba serviciul " + u.host + " (" + TolerantInputStream.describe(e) + ")."; break; }
            if (next == null || next.startsWith("!")) {
                String code = next == null ? "" : next.substring(1);
                r.problem = "Serviciul " + u.host + " nu a dat nicio destinație" + (code.isEmpty() ? "" : " (răspuns HTTP " + code + ")")
                    + ". Linkul poate fi inexistent, expirat, șters pentru abuz, sau ascuns în spatele unei pagini de avertizare. "
                    + "Kira NU a putut vedea unde duce, deci nu îl considera sigur.";
                break;
            }
            current = next;
            r.hops.add(current);
        }
        r.finalUrl = current;
        return r;
    }

    /** One question to a shortener. Returns the next address, or "!code" when it gave none. */
    private String askShortener(String current) throws Exception {
        String loc = null; int code;
        java.net.HttpURLConnection c = open(current, "HEAD");
        try { code = c.getResponseCode(); loc = c.getHeaderField("Location"); } finally { c.disconnect(); }
        if (code >= 300 && code < 400 && loc != null) return absolute(current, loc);
        // some services refuse HEAD or answer with a small HTML page ("meta refresh" / script) instead of a redirect
        c = open(current, "GET");
        try {
            code = c.getResponseCode();
            loc = c.getHeaderField("Location");
            if (code >= 300 && code < 400 && loc != null) return absolute(current, loc);
            if (code == 200) {
                java.io.InputStream in = c.getInputStream();
                byte[] buf = new byte[32 * 1024]; int got = 0, n;
                while (got < buf.length && (n = in.read(buf, got, buf.length - got)) > 0) got += n;
                String html = new String(buf, 0, got, StandardCharsets.ISO_8859_1);
                String found = findHtmlRedirect(html);
                if (found != null) return absolute(current, found);
            }
        } finally { c.disconnect(); }
        return "!" + code;
    }

    private static java.net.HttpURLConnection open(String url, String method) throws Exception {
        java.net.HttpURLConnection c = (java.net.HttpURLConnection) new java.net.URL(url).openConnection();
        c.setInstanceFollowRedirects(false);
        c.setRequestMethod(method);
        c.setConnectTimeout(6000); c.setReadTimeout(6000);
        c.setUseCaches(false);
        // not a browser: shorteners then answer with a plain redirect instead of a page with scripts
        c.setRequestProperty("User-Agent", RESOLVER_UA);
        c.setRequestProperty("Accept", "text/html;q=0.5, */*;q=0.1");
        return c;
    }

    private static String absolute(String base, String loc) throws Exception {
        return new java.net.URL(new java.net.URL(base), loc.trim()).toString();
    }

    private static final Pattern META_REFRESH = Pattern.compile("(?is)<meta[^>]+http-equiv\\s*=\\s*[\"']?refresh[^>]*content\\s*=\\s*[\"']?\\s*\\d*\\s*;?\\s*url\\s*=\\s*['\"]?([^\"'>\\s]+)");
    private static final Pattern META_REFRESH2 = Pattern.compile("(?is)<meta[^>]+content\\s*=\\s*[\"']?\\s*\\d*\\s*;\\s*url\\s*=\\s*['\"]?([^\"'>\\s]+)[^>]*http-equiv\\s*=\\s*[\"']?refresh");
    private static final Pattern JS_LOCATION = Pattern.compile("(?is)(?:window\\.|document\\.|top\\.)?location(?:\\.href)?\\s*(?:=|\\.replace\\(|\\.assign\\()\\s*[\"']((?:https?:)?//[^\"']+)[\"']");
    private static final Pattern CANONICAL = Pattern.compile("(?is)<(?:link[^>]+rel\\s*=\\s*[\"']?canonical[^>]*href|a[^>]+id\\s*=\\s*[\"']?(?:redirect|continue|link)[^>]*href)\\s*=\\s*[\"']((?:https?:)?//[^\"']+)[\"']");

    /** Finds the destination in a shortener's HTML answer (meta refresh, location script, canonical link). Never runs scripts. */
    static String findHtmlRedirect(String html) {
        if (html == null) return null;
        for (Pattern p : new Pattern[]{META_REFRESH, META_REFRESH2, JS_LOCATION, CANONICAL}) {
            Matcher m = p.matcher(html);
            if (m.find()) {
                String u = m.group(1).replace("&amp;", "&").replace("\\/", "/").trim();
                if (!u.isEmpty()) return u.startsWith("//") ? "https:" + u : u;
            }
        }
        return null;
    }

    /**
     * Builds the result shown after "Află destinația": the whole chain, the initial and the final domain,
     * every intermediate address checked locally, and a clear message when no destination was found
     * (instead of repeating the first analysis).
     */
    public Verdict analyzeResolution(String original, Resolution r, boolean allowOnline) {
        if (r.hops.size() < 2) {
            Verdict v = new Verdict();
            v.combinedScore = true;
            v.target = original;
            ParsedUrl p0 = ParsedUrl.parse(original);
            v.detail = p0 == null ? "" : p0.host;
            v.add(Verdict.Level.INFO, 30, r.problem != null ? r.problem : "Serviciul nu a dat nicio destinație.");
            v.reasons.add("Destinația a rămas necunoscută. Nu deschide linkul dacă nu știi sigur de la cine vine.");
            v.certainty = "destinație necunoscută";
            return v;
        }
        Verdict v = analyze(r.finalUrl, allowOnline);
        v.target = r.finalUrl;
        StringBuilder chain = new StringBuilder();
        for (int i = 0; i < r.hops.size(); i++) {
            ParsedUrl p = ParsedUrl.parse(r.hops.get(i));
            if (i > 0) chain.append("  →  ");
            chain.append(p == null ? abbreviate(r.hops.get(i), 40) : p.host);
        }
        // every intermediate address is checked too: a dangerous hop makes the whole link dangerous
        for (int i = 1; i < r.hops.size() - 1; i++) {
            Verdict h = analyze(r.hops.get(i), false);
            if (h.isThreat()) {
                v.add(h.level, Math.max(50, h.riskScore), "Pasul " + (i + 1) + " din lanț (" + h.detail + ") este suspect: " + stripLabel(h.reasons.isEmpty() ? "" : h.reasons.get(0)));
                v.sources.addAll(h.sources);
            }
        }
        ParsedUrl first = ParsedUrl.parse(original), last = ParsedUrl.parse(r.finalUrl);
        String firstHost = first == null ? original : first.host, lastHost = last == null ? r.finalUrl : last.host;
        if (r.hops.size() > 3) v.add(Verdict.Level.INFO, 15, "Linkul trece prin " + (r.hops.size() - 1) + " redirecționări, mai mult decât e normal.");
        if (r.problem != null) v.add(Verdict.Level.INFO, 20, r.problem);
        v.reasons.add("Lanțul de redirecționare: " + chain + ".");
        v.reasons.add("Domeniul inițial: " + firstHost + "  ·  domeniul final: " + lastHost + ". Site-ul final nu a fost deschis, doar adresa lui a fost analizată.");
        if (v.level == Verdict.Level.INFO && v.riskScore >= 50) v.level = Verdict.Level.SUSPICIOUS;
        v.shortened = false;
        return v;
    }

    /** Kept for older callers: only the final address. */
    public String resolveShortLink(String url) { return resolveRedirects(url).finalUrl; }

    private static String hostOf(String urlOrHost) {
        ParsedUrl p = ParsedUrl.parse(urlOrHost);
        return p == null ? String.valueOf(urlOrHost) : p.host;
    }

    public boolean isShortener(String host) { return host != null && matchesSet(host, shorteners) && !matchesSet(host, trusted); }

    // =================================================================== helpers

    private boolean isTrusted(String host) { return host != null && matchesSet(host.toLowerCase(Locale.ROOT), trusted); }

    /** Brand names of 5+ letters glued to other words, e.g. "paypalsecure", "revolutverify". */
    private static String brandInside(String label) {
        for (String b : BRANDS.keySet()) if (b.length() >= 5 && label.contains(b) && !label.equals(b)) return b;
        return null;
    }

    private static String lookalike(String token) {
        String norm = normalizeDigits(token);
        for (String b : BRANDS.keySet()) {
            if (b.length() < 4) continue;
            if (norm.equals(b)) return b;
            int d = distance(token, b);
            if (d == 1 || (b.length() >= 7 && d == 2)) return b;
            if (b.length() >= 5 && distance(norm, b) == 1) return b;
        }
        return null;
    }

    private static String normalizeDigits(String s) {
        return s.replace('0', 'o').replace('1', 'l').replace('3', 'e').replace('4', 'a').replace('5', 's').replace('7', 't')
            .replace('8', 'b').replace("rn", "m").replace("vv", "w");
    }

    private static String officialOf(String brand) { String[] d = BRANDS.get(brand); return d == null ? brand : d[0]; }

    static String skeleton(String unicode) {
        String n = Normalizer.normalize(unicode.toLowerCase(Locale.ROOT), Normalizer.Form.NFD).replaceAll("\\p{M}", "");
        StringBuilder b = new StringBuilder();
        for (char c : n.toCharArray()) { Character r = CONFUSABLE.get(c); b.append(r == null ? c : r); }
        return b.toString();
    }

    private static boolean mixedScripts(String host) {
        for (String label : host.split("\\.")) {
            boolean latin = false, other = false;
            for (int i = 0; i < label.length(); i++) {
                Character.UnicodeScript s = Character.UnicodeScript.of(label.codePointAt(i));
                if (s == Character.UnicodeScript.LATIN) latin = true;
                else if (s != Character.UnicodeScript.COMMON && s != Character.UnicodeScript.INHERITED) other = true;
            }
            if (latin && other) return true;
        }
        return false;
    }

    private static List<String> tokens(String s) {
        List<String> out = new ArrayList<String>();
        for (String t : s.toLowerCase(Locale.ROOT).split("[^a-z0-9\\u00a1-\\uffff]+")) if (!t.isEmpty()) out.add(t);
        return out;
    }

    private static List<String> credentialWords(String s) {
        List<String> out = new ArrayList<String>();
        Set<String> toks = new HashSet<String>(tokens(s));
        String low = s.toLowerCase(Locale.ROOT);
        for (String w : CREDENTIAL_WORDS) if (w.length() <= 4 ? toks.contains(w) : low.contains(w)) out.add(w);
        return out;
    }

    static String registrable(String host) {
        if (host.matches("[0-9.]+") || host.contains(":")) return host;
        String[] p = host.split("\\.");
        if (p.length <= 2) return host;
        for (int n = Math.min(3, p.length - 1); n >= 2; n--) {
            if (MULTI_SUFFIX.contains(joinFrom(p, p.length - n))) return joinFrom(p, p.length - n - 1);
        }
        return joinFrom(p, p.length - 2);
    }

    private static String suffixOf(String host) {
        String[] p = host.split("\\.");
        for (int n = Math.min(3, p.length - 1); n >= 2; n--) {
            String suffix = joinFrom(p, p.length - n);
            if (MULTI_SUFFIX.contains(suffix)) return suffix;
        }
        return p[p.length - 1];
    }

    private static String joinFrom(String[] p, int from) {
        StringBuilder b = new StringBuilder();
        for (int i = Math.max(0, from); i < p.length; i++) { if (b.length() > 0) b.append('.'); b.append(p[i]); }
        return b.toString();
    }

    static int distance(String a, String b) {
        if (Math.abs(a.length() - b.length()) > 2) return 99;
        int[] prev = new int[b.length() + 1], cur = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) prev[j] = j;
        for (int i = 1; i <= a.length(); i++) {
            cur[0] = i;
            for (int j = 1; j <= b.length(); j++)
                cur[j] = Math.min(Math.min(cur[j - 1] + 1, prev[j] + 1), prev[j - 1] + (a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1));
            int[] t = prev; prev = cur; cur = t;
        }
        return prev[b.length()];
    }

    private static boolean matchesSet(String host, Set<String> set) {
        String h = host;
        while (true) {
            if (set.contains(h)) return true;
            int dot = h.indexOf('.');
            if (dot < 0) return false;
            h = h.substring(dot + 1);
        }
    }

    private static int countChar(String s, char c) { int n = 0; for (int i = 0; i < s.length(); i++) if (s.charAt(i) == c) n++; return n; }
    private static String abbreviate(String s, int n) { return s.length() <= n ? s : s.substring(0, n) + "…"; }
    private static Set<String> set(String... s) { return new HashSet<String>(Arrays.asList(s)); }
    private static String join(List<String> parts) {
        StringBuilder b = new StringBuilder();
        for (String s : parts) { if (b.length() > 0) b.append(", "); b.append(s); }
        return b.toString();
    }

    // =================================================================== URL parsing

    /** Parses a URL the way a browser does, exposing every trick used to disguise the real destination. */
    static final class ParsedUrl {
        String scheme = "", host = "", unicodeHost = "", userinfo, ipv4, normalized = "";
        String decodedPath = "", decodedQuery = "";
        boolean obfuscatedIp, ipv6, encodedHost, encodedPathLetters;
        boolean doubleEncoded, queryDoubleEncoded, unicodeEscaped, localName;
        /** public | private | loopback | linklocal | unspecified | reserved (documentation, test, multicast) */
        String ipClass;
        String mappedIpv4;   // IPv4 hidden inside an IPv6 address (::ffff:a.b.c.d, NAT64, IPv4-compatible)
        int port = -1;
        final List<String> nestedUrls = new ArrayList<String>();
        /** 2.1.6: text after '#' (decoded). Browsers never send it, but the page's script can read it and redirect. */
        String fragment = "";
        /** Where each nested URL was found: "param", "fragment", "path" or "base64" (same order as nestedUrls). */
        final List<String> nestedWhere = new ArrayList<String>();
        static final int MAX_NESTED = 5;

        private void addNested(String url, String where) {
            if (url == null || nestedUrls.size() >= MAX_NESTED) return;
            String low = url.toLowerCase(Locale.ROOT);
            if (low.startsWith("//")) url = "https:" + url;
            for (String n : nestedUrls) if (n.equalsIgnoreCase(url)) return;
            nestedUrls.add(url); nestedWhere.add(where);
        }

        /** Looks at key=value pairs (query or fragment) for a destination, also when it is base64-encoded. */
        private void scanPairs(String text, String where) {
            for (String pair : text.split("[&;]")) {
                int eq = pair.indexOf('=');
                if (eq <= 0) continue;
                String key = pct(pair.substring(0, eq)).toLowerCase(Locale.ROOT).replaceAll("^.*[/?]", "");
                String val = pctAll(pair.substring(eq + 1)).trim();
                String vl = val.toLowerCase(Locale.ROOT);
                boolean urlish = vl.startsWith("http://") || vl.startsWith("https://") || vl.startsWith("//") || vl.startsWith("www.")
                    || (REDIRECT_KEYS.contains(key) && vl.matches("^[a-z0-9.-]+\\.[a-z]{2,}(/.*)?$"));
                if (urlish) { addNested(val, where); continue; }
                if (REDIRECT_KEYS.contains(key) || key.endsWith("url") || key.endsWith("uri")) {
                    String b = base64Url(pct(pair.substring(eq + 1), false).trim());
                    if (b != null) addNested(b, "base64");
                }
            }
        }

        /** A value like "aHR0cHM6Ly9ldmlsLmV4YW1wbGU=" that decodes to a web address, or null. */
        static String base64Url(String val) {
            if (val == null || val.length() < 12 || val.length() > 4000 || !val.matches("[A-Za-z0-9+/_-]+={0,2}")) return null;
            try {
                String norm = val.replace('-', '+').replace('_', '/');
                while (norm.length() % 4 != 0) norm += "=";
                String d = new String(java.util.Base64.getDecoder().decode(norm), StandardCharsets.UTF_8).trim();
                String dl = d.toLowerCase(Locale.ROOT);
                if ((dl.startsWith("http://") || dl.startsWith("https://")) && !d.matches(".*[\\x00-\\x1f].*")) return d;
            } catch (Exception ignored) {}
            return null;
        }

        static ParsedUrl parse(String raw) {
            if (raw == null) return null;
            String s = raw.trim().replaceAll("[\\s\\u200b-\\u200f\\u202a-\\u202e\\u2060\\ufeff]", "");
            if (s.isEmpty()) return null;
            ParsedUrl u = new ParsedUrl();
            String low = s.toLowerCase(Locale.ROOT);
            if (low.startsWith("data:") || low.startsWith("javascript:")) {
                u.scheme = low.substring(0, low.indexOf(':')); u.host = u.scheme; u.unicodeHost = u.scheme; return u;
            }
            s = s.replace('\\', '/');
            int se = s.indexOf("://");
            if (se > 0 && s.substring(0, se).matches("(?i)[a-z][a-z0-9+.-]*")) { u.scheme = s.substring(0, se).toLowerCase(Locale.ROOT); s = s.substring(se + 3); }
            else { u.scheme = "https"; if (s.startsWith("//")) s = s.substring(2); }
            String frag = "";
            int hash = s.indexOf('#'); if (hash >= 0) { frag = s.substring(hash + 1); s = s.substring(0, hash); }
            int end = s.length();
            for (int i = 0; i < s.length(); i++) if ("/?".indexOf(s.charAt(i)) >= 0) { end = i; break; }
            String authority = s.substring(0, end), rest = s.substring(end);
            int at = authority.lastIndexOf('@');
            if (at >= 0) { u.userinfo = pct(authority.substring(0, at)); authority = authority.substring(at + 1); }
            String hostPart = authority;
            if (hostPart.startsWith("[")) {
                int rb = hostPart.indexOf(']');
                if (rb < 0) return null;
                String lit = hostPart.substring(1, rb);
                lit = lit.replaceAll("%.*$", "");   // zone id (fe80::1%25wlan0) is local only
                byte[] a6 = parseIpv6(lit);
                if (a6 == null) return null;
                u.ipv6 = true; u.host = lit.toLowerCase(Locale.ROOT);
                classifyIpv6(u, a6);
                if (rb + 1 < hostPart.length() && hostPart.charAt(rb + 1) == ':') u.port = parsePort(hostPart.substring(rb + 2));
            } else {
                int colon = hostPart.lastIndexOf(':');
                if (colon >= 0) { u.port = parsePort(hostPart.substring(colon + 1)); hostPart = hostPart.substring(0, colon); }
                if (hostPart.contains("%")) {
                    u.encodedHost = true;
                    if (pctDepth(hostPart) >= 2) u.doubleEncoded = true;
                    if (hasUnicodeEscape(hostPart)) u.unicodeEscaped = true;
                    hostPart = pctAll(hostPart);
                }
                hostPart = hostPart.toLowerCase(Locale.ROOT).replace('。', '.').replaceAll("^\\.+|\\.+$", "");
                if (hostPart.isEmpty()) return null;
                String ip = parseIpv4(hostPart);
                if (ip != null) {
                    u.ipv4 = ip; u.host = ip; u.obfuscatedIp = !hostPart.equals(ip);
                    u.ipClass = ipv4Class(ip);
                } else if (hostPart.equals("localhost") || hostPart.endsWith(".localhost") || hostPart.equals("localhost.localdomain")) {
                    u.localName = true; u.host = hostPart; u.ipClass = "loopback";
                } else {
                    try { u.host = IDN.toASCII(hostPart, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT); }
                    catch (Exception e) { u.host = hostPart; }
                    if (!u.host.contains(".")) return null;
                }
            }
            try { u.unicodeHost = IDN.toUnicode(u.host, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT); } catch (Exception e) { u.unicodeHost = u.host; }
            String path = rest, query = "";
            int q = rest.indexOf('?');
            if (q >= 0) { path = rest.substring(0, q); query = rest.substring(q + 1); }
            u.decodedPath = pctAll(path);
            u.decodedQuery = pctAll(query);
            if (pctDepth(path) >= 2) u.doubleEncoded = true;
            if (pctDepth(query) >= 2) u.queryDoubleEncoded = true;
            if (hasUnicodeEscape(path) || hasUnicodeEscape(query)) u.unicodeEscaped = true;
            String once = path.replaceAll("(?i)%25", "%");
            u.encodedPathLetters = once.matches("(?i).*%(4[1-9a-f]|5[0-9a]|6[1-9a-f]|7[0-9a]|3[0-9]|2[de]).*") || once.matches("(?i).*%u00[2-7][0-9a-f].*");
            u.normalized = u.scheme + "://" + (u.ipv6 ? "[" + u.host + "]" : u.host) + (u.port > 0 ? ":" + u.port : "") + (path.isEmpty() ? "/" : path) + (query.isEmpty() ? "" : "?" + query);
            u.scanPairs(query, "param");
            // 2.1.6: destinations glued to the path (example.com/out/https://other.site) and hidden after '#'
            String dp = u.decodedPath;
            int hp = dp.toLowerCase(Locale.ROOT).indexOf("http", 1);
            if (hp > 0 && dp.substring(hp).toLowerCase(Locale.ROOT).matches("^https?:/{1,2}[^/].*")) u.addNested(dp.substring(hp).replaceFirst("(?i)^(https?):/(?!/)", "$1://"), "path");
            if (!frag.isEmpty()) {
                u.fragment = pctAll(frag);
                String fl = u.fragment.toLowerCase(Locale.ROOT);
                if (fl.startsWith("http://") || fl.startsWith("https://") || fl.startsWith("//")) u.addNested(u.fragment, "fragment");
                else {
                    int fq = u.fragment.indexOf('?');
                    u.scanPairs(fq >= 0 ? frag.substring(Math.min(frag.length(), frag.indexOf('?') + 1)) : frag, "fragment");
                    int fh = fl.indexOf("http");
                    if (u.nestedUrls.isEmpty() && fh >= 0 && fl.substring(fh).matches("^https?://.+")) u.addNested(u.fragment.substring(fh), "fragment");
                }
            }
            return u;
        }

        private static int parsePort(String s) { try { return Integer.parseInt(s); } catch (Exception e) { return -1; } }

        /** inet_aton rules: 1-4 parts, each decimal, 0x-hex or 0-octal; the last part fills the remaining bytes. */
        static String parseIpv4(String h) {
            if (!h.matches("(?i)^[0-9a-fx.]+$") || !h.matches("^[0-9].*")) return null;
            String[] parts = h.split("\\.", -1);
            if (parts.length > 4) return null;
            long[] v = new long[parts.length];
            for (int i = 0; i < parts.length; i++) {
                String p = parts[i].toLowerCase(Locale.ROOT);
                if (p.isEmpty()) return null;
                try {
                    if (p.startsWith("0x")) v[i] = p.length() == 2 ? 0 : Long.parseLong(p.substring(2), 16);
                    else if (p.length() > 1 && p.startsWith("0")) v[i] = Long.parseLong(p.substring(1), 8);
                    else v[i] = Long.parseLong(p);
                } catch (Exception e) { return null; }
            }
            long ip = 0;
            for (int i = 0; i < parts.length - 1; i++) { if (v[i] > 255) return null; ip = (ip << 8) | v[i]; }
            int restBytes = 5 - parts.length;
            long last = v[parts.length - 1];
            if (last >= (1L << (8 * restBytes))) return null;
            ip = (ip << (8 * restBytes)) | last;
            return ((ip >> 24) & 255) + "." + ((ip >> 16) & 255) + "." + ((ip >> 8) & 255) + "." + (ip & 255);
        }

        static String pct(String s) { return pct(s, true); }

        static String pct(String s, boolean plusIsSpace) {
            if (s.indexOf('%') < 0 && (!plusIsSpace || s.indexOf('+') < 0)) return s;
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] b = s.getBytes(StandardCharsets.UTF_8);
            for (int i = 0; i < b.length; i++) {
                if (b[i] == '%' && i + 5 < b.length && (b[i + 1] == 'u' || b[i + 1] == 'U')
                    && hex(b[i + 2]) >= 0 && hex(b[i + 3]) >= 0 && hex(b[i + 4]) >= 0 && hex(b[i + 5]) >= 0) {
                    char ch = (char) ((hex(b[i + 2]) << 12) | (hex(b[i + 3]) << 8) | (hex(b[i + 4]) << 4) | hex(b[i + 5]));
                    byte[] enc = String.valueOf(ch).getBytes(StandardCharsets.UTF_8);
                    out.write(enc, 0, enc.length); i += 5;
                }
                else if (b[i] == '%' && i + 2 < b.length && hex(b[i + 1]) >= 0 && hex(b[i + 2]) >= 0) { out.write(hex(b[i + 1]) * 16 + hex(b[i + 2])); i += 2; }
                else if (b[i] == '+' && plusIsSpace) out.write(' ');
                else out.write(b[i]);
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        }

        /** How many decoding rounds a text needs before no %-escape is left (2+ = double encoding). '+' is ignored. */
        static int pctDepth(String s) {
            int n = 0;
            for (int i = 0; i < 6; i++) {
                if (s.indexOf('%') < 0) break;
                String d = pct(s, false);
                if (d.equals(s)) break;
                n++; s = d;
            }
            return n;
        }

        static boolean hasUnicodeEscape(String s) {
            String low = s.toLowerCase(Locale.ROOT);
            return low.matches("(?s).*%(25)*u[0-9a-f]{4}.*");
        }

        static String ipv4Class(String ip) {
            String[] p = ip.split("\\.");
            int a = Integer.parseInt(p[0]), b = Integer.parseInt(p[1]), c = Integer.parseInt(p[2]);
            if (a == 127) return "loopback";
            if (a == 0) return "unspecified";
            if (a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) || (a == 100 && b >= 64 && b <= 127)) return "private";
            if (a == 169 && b == 254) return "linklocal";
            if ((a == 192 && b == 0 && c == 2) || (a == 198 && b == 51 && c == 100) || (a == 203 && b == 0 && c == 113)
                || (a == 198 && (b == 18 || b == 19)) || (a == 192 && b == 0 && c == 0) || a >= 224) return "reserved";
            return "public";
        }

        /** RFC 4291 text form (with "::" and an optional trailing dotted IPv4) to 16 bytes, or null. */
        static byte[] parseIpv6(String s) {
            if (s == null || s.isEmpty() || !s.matches("(?i)[0-9a-f:.]+")) return null;
            int[] g = new int[8];
            String head = s, tail = "";
            int dc = s.indexOf("::");
            if (dc >= 0) { if (s.indexOf("::", dc + 1) >= 0) return null; head = s.substring(0, dc); tail = s.substring(dc + 2); }
            List<Integer> h = groups6(head), t = groups6(tail);
            if (h == null || t == null) return null;
            int total = h.size() + t.size();
            if (dc < 0 ? total != 8 : total > 7) return null;
            for (int i = 0; i < h.size(); i++) g[i] = h.get(i);
            for (int i = 0; i < t.size(); i++) g[8 - t.size() + i] = t.get(i);
            byte[] out = new byte[16];
            for (int i = 0; i < 8; i++) { out[2 * i] = (byte) (g[i] >> 8); out[2 * i + 1] = (byte) g[i]; }
            return out;
        }

        private static List<Integer> groups6(String s) {
            List<Integer> out = new ArrayList<Integer>();
            if (s.isEmpty()) return out;
            String[] parts = s.split(":", -1);
            for (int i = 0; i < parts.length; i++) {
                String x = parts[i];
                if (i == parts.length - 1 && x.contains(".")) {
                    if (!x.matches("\\d{1,3}(\\.\\d{1,3}){3}")) return null;
                    String[] o = x.split("\\.");
                    int[] v = new int[4];
                    for (int k = 0; k < 4; k++) { v[k] = Integer.parseInt(o[k]); if (v[k] > 255) return null; }
                    out.add((v[0] << 8) | v[1]); out.add((v[2] << 8) | v[3]);
                } else {
                    if (x.isEmpty() || x.length() > 4 || !x.matches("(?i)[0-9a-f]+")) return null;
                    out.add(Integer.parseInt(x, 16));
                }
            }
            return out;
        }

        static void classifyIpv6(ParsedUrl u, byte[] a) {
            boolean zero10 = true;
            for (int i = 0; i < 10; i++) if (a[i] != 0) zero10 = false;
            boolean allZero = zero10 && a[10] == 0 && a[11] == 0 && a[12] == 0 && a[13] == 0 && a[14] == 0 && a[15] == 0;
            String v4 = (a[12] & 255) + "." + (a[13] & 255) + "." + (a[14] & 255) + "." + (a[15] & 255);
            boolean nat64 = (a[0] & 255) == 0x00 && (a[1] & 255) == 0x64 && (a[2] & 255) == 0xff && (a[3] & 255) == 0x9b;
            for (int i = 4; i < 12 && nat64; i++) if (a[i] != 0) nat64 = false;
            if (allZero) { u.ipClass = "unspecified"; return; }
            if (zero10 && a[10] == 0 && a[11] == 0 && a[12] == 0 && a[13] == 0 && a[14] == 0 && a[15] == 1) { u.ipClass = "loopback"; return; }
            if ((zero10 && (a[10] & 255) == 0xff && (a[11] & 255) == 0xff) || (zero10 && a[10] == 0 && a[11] == 0) || nat64) {
                u.mappedIpv4 = v4; u.ipClass = ipv4Class(v4); return;
            }
            int b0 = a[0] & 255, b1 = a[1] & 255;
            if (b0 == 0xfe && (b1 & 0xc0) == 0x80) u.ipClass = "linklocal";
            else if ((b0 & 0xfe) == 0xfc) u.ipClass = "private";
            else if (b0 == 0x20 && b1 == 0x01 && (a[2] & 255) == 0x0d && (a[3] & 255) == 0xb8) u.ipClass = "reserved";
            else if (b0 == 0xff) u.ipClass = "reserved";
            else u.ipClass = "public";
        }

        static String pctAll(String s) {
            for (int i = 0; i < 6; i++) { String d = pct(s); if (d.equals(s)) break; s = d; }
            return s;
        }

        private static int hex(byte c) {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }
    }
}
