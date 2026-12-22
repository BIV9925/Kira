package com.kira.mobile;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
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
 * 2.4.0: message (SMS / WhatsApp / e-mail text) fraud engine, separated from the URL engine and driven by a
 * rules file (assets/rules/message_rules.txt, plus the rules of an installed Knowledge Pack).
 *
 * How a message is judged:
 *  1. Text is normalised (lower case, no diacritics).
 *  2. Protective sentences ("nu divulga nimănui codul", "nu transfera bani", "nu este necesară nicio plată") are set aside:
 *     a warning is not a request. Only the warning clause is removed, so "nu spune nimănui, dar trimite-mi codul" still asks.
 *  3. Each rule needs a COMBINATION of clues (all= / any=) and may have exceptions (none=), so isolated words never decide.
 *  4. Independent signs are combined (100 - (100-a)(100-b)/100). Weak signs (urgency, a brand name, a link) only count
 *     next to a real sign. One "strong" sign (e.g. someone asks for the code) is enough for "Suspect".
 *
 * Pure Java (no Android), so it is tested offline by tools/tests/run-tests.sh. Nothing is stored or sent.
 */
public final class MessageEngine {

    static final class Rule {
        String id, category, text, group;
        int points, alone, linkPoints = -1;
        boolean strong, weak, full, needLink, noLink;
        final List<String> all = new ArrayList<String>(), any = new ArrayList<String>(), none = new ArrayList<String>();
    }

    private static final class Sign {
        final String text, category; final int points; final boolean strong;
        Sign(String text, int points, boolean strong, String category) { this.text = text; this.points = points; this.strong = strong; this.category = category; }
    }

    private final Map<String, String> defs = new LinkedHashMap<String, String>();
    private final Map<String, Rule> rules = new LinkedHashMap<String, Rule>();
    private final Map<String, String> categories = new HashMap<String, String>();
    private final Map<String, Pattern> compiled = new HashMap<String, Pattern>();
    /** Problems found while loading (bad regex, unknown pattern name). Used to reject a broken Knowledge Pack. */
    final List<String> errors = new ArrayList<String>();
    private String version = "0";
    /** 2.5.0: offline text model (assets/ml/kira_text.bin); null = rules only. */
    private TextModel model;

    public MessageEngine withModel(TextModel m) { model = m; return this; }
    public TextModel model() { return model; }

    /** Loads one or more rule files; a later file overrides rules and patterns of an earlier one. */
    public MessageEngine(InputStream... sources) {
        for (InputStream in : sources) {
            if (in == null) continue;
            try { load(in); } catch (Exception e) { errors.add("citire: " + e.getMessage()); }
        }
        compileAll();
    }

    /** Model probability from which the model alone is enough for "Suspect" (measured on the validation data, see tools/ml/). */
    static final float MODEL_SURE = 0.985f;
    private static final Pattern WORD = Pattern.compile("[\\p{L}\\p{N}]+");

    public String version() { return version; }
    public int size() { return rules.size(); }

    // ------------------------------------------------------------------ loading

    private void load(InputStream in) throws Exception {
        BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
        String line; int no = 0;
        while ((line = r.readLine()) != null) {
            no++;
            String s = line.trim();
            if (s.isEmpty() || s.startsWith("#")) continue;
            if (s.startsWith("version")) { int eq = s.indexOf('='); if (eq > 0) version = s.substring(eq + 1).trim(); continue; }
            if (s.startsWith("%")) {
                int eq = s.indexOf('=');
                if (eq > 1) categories.put(s.substring(1, eq).trim(), s.substring(eq + 1).trim());
                continue;
            }
            if (s.startsWith("@")) {
                int eq = s.indexOf('=');
                if (eq < 2) { errors.add("rândul " + no + ": definiție fără '='"); continue; }
                boolean append = s.charAt(eq - 1) == '+';
                String name = s.substring(1, append ? eq - 1 : eq).trim();
                String rx = s.substring(eq + 1).trim();
                if (!name.matches("[A-Z0-9_]+")) { errors.add("rândul " + no + ": nume invalid " + name); continue; }
                if (append && defs.containsKey(name)) defs.put(name, "(?:" + defs.get(name) + ")|(?:" + rx + ")");
                else defs.put(name, rx);
                continue;
            }
            String[] p = s.split("\\|", 6);
            for (int i = 0; i < p.length; i++) p[i] = p[i].trim();
            if (p.length == 2 && "off".equalsIgnoreCase(p[1])) { rules.remove(p[0]); continue; }
            if (p.length < 6) { errors.add("rândul " + no + ": regulă incompletă"); continue; }
            Rule rule = new Rule();
            rule.id = p[0]; rule.category = p[1]; rule.text = p[5];
            try {
                String[] pts = p[2].split("/");
                rule.points = Integer.parseInt(pts[0].trim());
                rule.alone = pts.length > 1 ? Integer.parseInt(pts[1].trim()) : rule.points;
            } catch (Exception e) { errors.add("rândul " + no + ": punctaj invalid"); continue; }
            for (String f : p[3].split("[,\\s]+")) {
                f = f.trim();
                if (f.isEmpty() || f.equals("-")) continue;
                if (f.equals("strong")) rule.strong = true;
                else if (f.equals("weak")) rule.weak = true;
                else if (f.equals("full")) rule.full = true;
                else if (f.equals("link")) rule.needLink = true;
                else if (f.equals("nolink")) rule.noLink = true;
                else if (f.startsWith("group=")) rule.group = f.substring(6);
                else if (f.startsWith("linkpts=")) {
                    try { rule.linkPoints = Integer.parseInt(f.substring(8)); } catch (Exception e) { errors.add("rândul " + no + ": linkpts invalid"); }
                } else errors.add("rândul " + no + ": opțiune necunoscută " + f);
            }
            for (String c : p[4].split("\\s+")) {
                List<String> target = c.startsWith("all=") ? rule.all : c.startsWith("any=") ? rule.any : c.startsWith("none=") ? rule.none : null;
                if (target == null) { if (!c.isEmpty()) errors.add("rândul " + no + ": condiție necunoscută " + c); continue; }
                for (String n : c.substring(c.indexOf('=') + 1).split(",")) {
                    n = n.trim();
                    if (n.startsWith("@")) n = n.substring(1);
                    if (!n.isEmpty()) target.add(n);
                }
            }
            if (rule.all.isEmpty() && rule.any.isEmpty()) { errors.add("rândul " + no + ": regula " + rule.id + " nu are condiții"); continue; }
            rules.remove(rule.id);
            rules.put(rule.id, rule);
        }
    }

    private void compileAll() {
        Set<String> needed = new LinkedHashSet<String>();
        for (Rule r : rules.values()) { needed.addAll(r.all); needed.addAll(r.any); needed.addAll(r.none); }
        for (String n : new String[]{"PROTECTIVE", "NOT_PROTECTIVE", "GIVES_CODE", "CLAUSE_SPLIT"}) needed.add(n);
        if (defs.containsKey("REPORTING")) needed.add("REPORTING");
        for (String n : needed) {
            if (!defs.containsKey(n)) { errors.add("tiparul @" + n + " nu este definit"); continue; }
            try { compiled.put(n, Pattern.compile(expand(n, 0))); }
            catch (Exception e) { errors.add("tiparul @" + n + ": " + e.getMessage()); }
        }
        // a rule that refers to a broken pattern is switched off instead of matching wrongly
        for (java.util.Iterator<Rule> it = rules.values().iterator(); it.hasNext(); ) {
            Rule r = it.next();
            boolean ok = true;
            for (List<String> l : java.util.Arrays.asList(r.all, r.any, r.none)) for (String n : l) if (!compiled.containsKey(n)) ok = false;
            if (!ok) it.remove();
        }
    }

    private static final Pattern REF = Pattern.compile("\\{\\{([A-Z0-9_]+)\\}\\}");

    private String expand(String name, int depth) {
        if (depth > 12) throw new IllegalStateException("definiții circulare la @" + name);
        String rx = defs.get(name);
        if (rx == null) throw new IllegalStateException("@" + name + " nu este definit");
        Matcher m = REF.matcher(rx);
        StringBuffer b = new StringBuffer();
        while (m.find()) m.appendReplacement(b, Matcher.quoteReplacement("(?:" + expand(m.group(1), depth + 1) + ")"));
        m.appendTail(b);
        return b.toString();
    }

    private boolean find(String pattern, String text) {
        Pattern p = compiled.get(pattern);
        return p != null && p.matcher(text).find();
    }

    // ------------------------------------------------------------------ analysis

    /** Lower case, diacritics removed (both comma and cedilla forms), quotes unified, spaces collapsed. */
    static String plain(String s) {
        String n = Normalizer.normalize(s.toLowerCase(Locale.ROOT), Normalizer.Form.NFD).replaceAll("\\p{M}", "");
        n = n.replace('ș', 's').replace('ş', 's').replace('ț', 't').replace('ţ', 't').replace('’', '\'').replace('‘', '\'')
            .replace('„', '"').replace('”', '"').replace('“', '"');
        return n.replaceAll("[ \\t\\u00a0]+", " ");
    }

    /**
     * Always returns a verdict (2.4.0): the text analysis is shown even when the message has no link and nothing
     * suspicious, so the user can see that Kira looked at it.
     */
    public Verdict analyze(String text, int linkCount) { return analyze(text, linkCount, null); }

    /**
     * @param officialLinks links of the message that go to official sites (2.5.0): they do not count as "pushed" links
     *                      and are left out of the text the model sees.
     */
    public Verdict analyze(String text, int linkCount, List<String> officialLinks) {
        int nOfficial = officialLinks == null ? 0 : Math.min(linkCount, officialLinks.size());
        linkCount -= nOfficial;
        Verdict v = new Verdict();
        v.combinedScore = true;
        v.kind = "message";
        v.target = "Analiza textului mesajului";
        v.detail = "Analizat local, nu a fost salvat.";
        String trimmed = text == null ? "" : text.trim();
        if (trimmed.replaceAll("\\s+", "").length() < 12) {
            v.status = Verdict.Status.UNSCANNABLE;
            v.level = Verdict.Level.INFO;
            v.reasons.add("Textul e prea scurt ca să poată fi analizat (sub 12 caractere). Lipește tot mesajul primit.");
            return v;
        }
        String t = " " + plain(trimmed) + " ";
        List<String> sentences = new ArrayList<String>();
        for (String sn : t.split("(?<=[.!?\\n])\\s+|\\n+")) if (!sn.trim().isEmpty()) sentences.add(" " + sn.trim() + " ");

        // protective sentences are not requests, whatever words they contain
        boolean protective = false;
        StringBuilder askable = new StringBuilder();
        Pattern split = compiled.get("CLAUSE_SPLIT");
        for (String sn : sentences) {
            if (!isProtective(sn)) { askable.append(sn).append(' '); continue; }
            for (String clause : split == null ? new String[]{sn} : split.split(sn)) {
                if (isProtective(clause)) protective = true;
                else askable.append(' ').append(clause).append(' ');
            }
            askable.append(". ");
        }
        String a = askable.toString();
        boolean givesCode = find("GIVES_CODE", t);

        List<Sign> signs = new ArrayList<Sign>();
        Set<String> groups = new HashSet<String>();
        for (Rule r : rules.values()) if (!r.weak) evaluate(r, t, a, linkCount, groups, signs, true);
        // 2.5.0: the offline model catches fraud worded in a way no rule expected
        // a warning ("your bank will never ask…") is not a request: the model reads the text without those sentences, like the rules
        String forModel = protective ? a : trimmed;
        if (officialLinks != null) for (String l : officialLinks) forModel = forModel.replace(l, " ");
        int words = 0;
        for (Matcher wm = WORD.matcher(forModel); wm.find(); ) words++;
        TextModel.Result mr = model == null || (protective && words < 4) ? null : model.score(forModel);
        if (mr != null && mr.used) {
            int pct = Math.round(mr.probability * 100);
            // very short texts carry too little for the model to be sure: at most "Atenție"
            boolean shortText = words < 6;
            boolean sure = !shortText && mr.probability >= Math.max(model.suspect, MODEL_SURE);
            if (mr.probability >= model.suspect && !shortText)
                signs.add(new Sign("modelul AI offline al Kira recunoaște în text tiparul mesajelor de fraudă și spam pe care a fost antrenat (" + pct + "% asemănare)",
                    sure ? 60 : 45, sure, null));
            // news ("Bitcoin a crescut cu 4%, potrivit…") only looks like fraud: it asks for nothing and leads nowhere
            else if (signs.isEmpty() && linkCount == 0 && find("REPORTING", t)) { }
            else if (mr.probability >= model.attention || (shortText && mr.probability >= model.suspect))
                signs.add(new Sign("modelul AI offline găsește asemănări cu mesajele de fraudă (" + pct + "%)", 25, false, null));
        }
        // 2.6.0: one plain line that shows what the AI model contributed (also when it found nothing)
        if (mr != null && mr.used) {
            int pct = Math.round(mr.probability * 100);
            v.aiNote = mr.probability >= model.suspect ? "🤖 Analiza AI: seamănă puternic cu mesajele de fraudă și spam (" + pct + "%)"
                : mr.probability >= model.attention ? "🤖 Analiza AI: are asemănări cu mesajele de fraudă (" + pct + "%)"
                : "🤖 Analiza AI: nu seamănă cu fraudele cunoscute (" + pct + "% asemănare)";
        } else if (mr != null) v.aiNote = "🤖 Analiza AI: modelul știe doar română și engleză; aici au lucrat doar regulile.";
        boolean anyReal = !signs.isEmpty();
        for (Rule r : rules.values()) if (r.weak) evaluate(r, t, a, linkCount, groups, signs, anyReal);

        v.certainty = "estimare locală Kira (" + (mr != null && mr.used ? "reguli + model AI offline" : "reguli") + ", după conținutul textului, nu după expeditor)";
        boolean strong = false; int realCount = 0;
        for (Sign sg : signs) { if (sg.strong) strong = true; if (sg.points >= 20) realCount++; }
        int score = 0;
        for (Sign sg : signs) score = Math.round(100f - (100f - score) * (100f - sg.points) / 100f);

        if (signs.isEmpty() || score < 20) {
            v.level = Verdict.Level.CLEAN;
            v.reasons.add("Nu am găsit semne clare de înșelătorie în text: nu cere coduri, bani, date de card sau acces la telefon.");
            if (mr != null && mr.used)
                v.reasons.add("Modelul AI offline: " + Math.round(mr.probability * 100) + "% asemănare cu mesajele de fraudă din antrenare (sub pragul de atenție).");
            else if (mr != null)
                v.reasons.add("Modelul AI offline este antrenat pe română și engleză; pentru acest text s-au folosit doar regulile.");
            if (protective) v.reasons.add("Conține un avertisment corect (de ex. „nu divulga nimănui codul”, „nu transfera bani”), tipic pentru mesajele reale.");
            if (givesCode) v.reasons.add("Îți dă un cod (nu ți-l cere). Folosește-l doar dacă tu ai cerut acum acel cod și nu-l spune nimănui.");
            if (!signs.isEmpty()) {
                StringBuilder weak = new StringBuilder();
                for (Sign sg : signs) { if (weak.length() > 0) weak.append("; "); weak.append(sg.text); }
                v.reasons.add("Semne slabe, care singure nu înseamnă fraudă: " + weak + ".");
                v.riskScore = score;
            }
            if (nOfficial > 0) v.reasons.add("Linkul din mesaj duce la un site oficial (" + hostOnly(officialLinks.get(0)) + ").");
            v.reasons.add("Lipsa semnelor nu dovedește că mesajul e real. Dacă ai dubii, sună la numărul oficial de pe card sau din aplicație.");
            return v;
        }
        StringBuilder list = new StringBuilder();
        Set<String> cats = new LinkedHashSet<String>();
        for (Sign sg : signs) {
            if (sg.points >= 10 || strong) { if (list.length() > 0) list.append("; "); list.append(sg.text); }
            if (sg.points >= 20 && sg.category != null && categories.containsKey(sg.category)) cats.add(categories.get(sg.category));
        }
        // suspect = one strong sign, or independent signs that together pass 40 (a link counts as one when it is pushed)
        Verdict.Level lvl = strong || (score >= 40 && (realCount >= 2 || (realCount >= 1 && linkCount > 0))) ? Verdict.Level.SUSPICIOUS : Verdict.Level.INFO;
        for (Sign sg : signs) v.add(lvl == Verdict.Level.SUSPICIOUS && sg.strong ? Verdict.Level.SUSPICIOUS : Verdict.Level.INFO, sg.points, null);
        v.level = lvl;
        v.reasons.add((lvl == Verdict.Level.SUSPICIOUS ? "Mesajul are tiparul unei înșelătorii: " : "Semne de atenție în text: ") + list + ".");
        if (!cats.isEmpty()) v.category = join(cats);
        if (!cats.isEmpty() && mr != null && mr.used && mr.probability >= model.attention)
            v.aiNote = "🤖 Analiza AI: seamănă cu fraudele de tip „" + join(cats) + "” (" + Math.round(mr.probability * 100) + "%)";
        if (protective && !strong) v.reasons.add("Mesajul conține și un avertisment de tipul „nu divulga codul”, ceea ce apare des în mesajele reale.");
        if (strong || lvl == Verdict.Level.SUSPICIOUS)
            v.reasons.add("Băncile, poliția, firmele de curierat, Apple, Microsoft și WhatsApp nu cer niciodată prin mesaj coduri, PIN, date de card, "
                + "transferuri într-un „cont sigur” sau instalarea unei aplicații de control de la distanță. Nu răspunde și nu da nimic.");
        if (nOfficial > 0) v.reasons.add(nOfficial == 1 ? "Linkul din mesaj duce la un site oficial (" + hostOnly(officialLinks.get(0)) + "); verifică totuși adresa înainte să introduci date."
            : "Linkurile din mesaj duc la site-uri oficiale; verifică totuși adresele înainte să introduci date.");
        else if (linkCount == 0) v.reasons.add("Mesajul nu conține linkuri; analiza de mai sus privește doar textul.");
        return v;
    }

    private boolean isProtective(String s) {
        return find("PROTECTIVE", s) && !find("NOT_PROTECTIVE", s);
    }

    private void evaluate(Rule r, String full, String askable, int links, Set<String> groups, List<Sign> out, boolean withReal) {
        if (r.needLink && links == 0) return;
        if (r.noLink && links > 0) return;
        if (r.group != null && groups.contains(r.group)) return;
        String target = r.full ? full : askable;
        for (String n : r.all) if (!find(n, target)) return;
        if (!r.any.isEmpty()) {
            boolean one = false;
            for (String n : r.any) if (find(n, target)) { one = true; break; }
            if (!one) return;
        }
        for (String n : r.none) if (find(n, full)) return;
        int pts = r.weak ? (withReal ? r.points : r.alone) : (links > 0 && r.linkPoints >= 0 ? r.linkPoints : r.points);
        if (pts <= 0) return;
        if (r.group != null) groups.add(r.group);
        out.add(new Sign(r.text, pts, r.strong, r.category));
    }

    private static String hostOnly(String url) {
        return url.replaceFirst("(?i)^[a-z]+://", "").replaceFirst("[/?#].*$", "").toLowerCase(Locale.ROOT);
    }

    private static String join(Set<String> s) {
        StringBuilder b = new StringBuilder();
        for (String x : s) { if (b.length() > 0) b.append(", "); b.append(x); }
        return b.toString();
    }
}
