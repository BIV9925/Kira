package com.kira.mobile;

import java.util.ArrayList;
import java.util.List;

/** Result of scanning one app, file or link. */
public final class Verdict {
    public enum Level { CLEAN, INFO, SUSPICIOUS, MALWARE, ERROR }

    public String target = "";      // app label, file name or URL
    public String detail = "";       // package name, path, host
    public Level level = Level.CLEAN;
    public int riskScore = 0;        // 0..100, higher = more dangerous
    public final List<String> reasons = new ArrayList<String>();
    public String sha256;
    public boolean limited;          // scan could not read everything
    public String capabilities;
    public String redirectTo;        // links: destination hidden in a parameter
    /** 2.6.0 links: domain that may be blocked in the web filter (dangerous, not shared hosting / official). Not stored. */
    public String blockHost;
    public boolean shortened;        // links: known URL shortener      // informational only, never counted as risk

    /** Links: "malware" (confirmed by a list), "phishing", "suspect", "http" (only unencrypted) or "". */
    public String tier = "";

    /** Who identified the problem: a signature database, Google, VirusTotal, Kira's rules or Kira's heuristics. */
    public final java.util.LinkedHashSet<String> sources = new java.util.LinkedHashSet<String>();
    static final String SRC_RULES = "Regulile Kira (cod / conținut)";
    static final String SRC_HEURISTIC = "Analiza Kira (comportament)";
    public void src(String s) { if (s != null && !s.isEmpty()) sources.add(s); }

    /**
     * 2.4.0: how complete the analysis was. A file that could not be read, or was read only partly, is never "Curat".
     * FULL = everything checked, PARTIAL = part of the content was not checked (see {@link #limited}),
     * CORRUPT = damaged/invalid format, UNSCANNABLE = nothing could be analysed.
     */
    public enum Status { FULL, PARTIAL, CORRUPT, UNSCANNABLE }
    public Status status = Status.FULL;
    /** MALWARE confirmed by an exact signature (hash/certificate/package database, EICAR, VirusTotal), not only by Kira's rules. */
    public boolean confirmed;
    /** Short plain-language note about what kind of detection this is (e.g. "cod sursă – doar referință"). */
    public String category;
    /** 2.8.0: the user marked this app as trusted. Not stored. */
    public boolean trusted;
    /** 2.8.0 apps: harmless differences from the previous version (shown in the Pro report). Not stored. */
    public String changes;
    /** 3.0.0 apps: put on the phone by its maker: it can only be switched off, not uninstalled. */
    public boolean preinstalled;
    /** 2.8.0: spy app installed by somebody else on the victim's phone: removing it can alert that person. */
    public boolean stalkerware;

    public String kind = "";         // "app" | "file" | "link"
    public String uri;               // file findings: where the file is

    // ---- 2.6.0: simple view (plain verdict, compact rows, details on tap) and Kira Pro

    /** One compact row: icon + title + short state on the right; {@link #detail} opens when tapped. */
    public static final class Item {
        public String icon = "•", title = "", state = "", detail;
        /** 0 = ok/neutral, 1 = info, 2 = warning, 3 = danger. */
        public int tone;
        /** The permission is granted / the service is active (shown first, in normal text colour). */
        public boolean on;
        /** 3.0.0 permissions: 0 = the usual ones, 1 = special access (another place in Android's settings), 2 = only listed. */
        public int section;
        public Item() {}
        public Item(String icon, String title, String state, String detail, int tone, boolean on) {
            this.icon = icon; this.title = title; this.state = state; this.detail = detail; this.tone = tone; this.on = on;
        }
        org.json.JSONObject json() {
            org.json.JSONObject o = new org.json.JSONObject();
            try { o.put("i", icon); o.put("t", title); o.put("s", state); if (detail != null) o.put("d", detail); o.put("o", tone); o.put("on", on); if (section != 0) o.put("x", section); } catch (Exception ignored) {}
            return o;
        }
        static Item of(org.json.JSONObject o) {
            Item i = new Item(o.optString("i", "•"), o.optString("t"), o.optString("s"), o.isNull("d") ? null : o.optString("d", null), o.optInt("o"), o.optBoolean("on"));
            i.section = o.optInt("x");
            return i;
        }
    }
    /** Apps: one row per sensitive permission (granted first). */
    public final List<Item> items = new ArrayList<Item>();
    /** Short plain lines shown under the verdict (privacy: trackers, unusual permissions). */
    public final List<Item> notes = new ArrayList<Item>();
    /** Plain verdict written by the engine (else {@link #plainHeadline()} builds one). */
    public String headline;
    /** Messages: what the offline AI model said, e.g. "🤖 Analiza AI: seamănă cu mesajele de fraudă (87%)". */
    public String aiNote;
    /** Apps: guessed type ("o lanternă"), tracker names ("AppsFlyer|profilare"). */
    public String appType;
    public final List<String> trackers = new ArrayList<String>();
    /** Kira Pro: extra technical sections ("## Titlu" lines start a section). Shown in the Pro report and exported. */
    public String pro;

    public org.json.JSONObject toJson() {
        org.json.JSONObject o = new org.json.JSONObject();
        try {
            o.put("t", target); o.put("d", detail); o.put("l", level.name()); o.put("s", riskScore);
            o.put("r", new org.json.JSONArray(reasons)); o.put("c", capabilities); o.put("h", sha256);
            o.put("k", kind); o.put("src", new org.json.JSONArray(sources)); o.put("tier", tier); o.put("u", uri); o.put("lim", limited);
            o.put("cs", combinedScore); if (certainty != null) o.put("cert", certainty);
            o.put("st", status.name()); o.put("conf", confirmed); if (preinstalled) o.put("pre", true); if (category != null) o.put("cat", category);
            if (!items.isEmpty()) { org.json.JSONArray a = new org.json.JSONArray(); for (Item i : items) a.put(i.json()); o.put("it", a); }
            if (!notes.isEmpty()) { org.json.JSONArray a = new org.json.JSONArray(); for (Item i : notes) a.put(i.json()); o.put("nt", a); }
            if (headline != null) o.put("hl", headline);
            if (aiNote != null) o.put("ai", aiNote);
            if (appType != null) o.put("ty", appType);
            if (!trackers.isEmpty()) o.put("tr", new org.json.JSONArray(trackers));
            if (pro != null) o.put("pro", pro);
        } catch (Exception ignored) {}
        return o;
    }

    public static Verdict fromJson(org.json.JSONObject o) {
        Verdict v = new Verdict();
        v.target = o.optString("t"); v.detail = o.optString("d");
        try { v.level = Level.valueOf(o.optString("l", "CLEAN")); } catch (Exception e) { v.level = Level.INFO; }
        v.riskScore = o.optInt("s"); v.kind = o.optString("k"); v.tier = o.optString("tier", ""); v.limited = o.optBoolean("lim");
        v.combinedScore = o.optBoolean("cs"); v.certainty = o.isNull("cert") ? null : o.optString("cert", null);
        v.capabilities = o.isNull("c") ? null : o.optString("c", null);
        try { v.status = Status.valueOf(o.optString("st", "FULL")); } catch (Exception e) { v.status = Status.FULL; }
        v.confirmed = o.optBoolean("conf"); v.preinstalled = o.optBoolean("pre"); v.category = o.isNull("cat") ? null : o.optString("cat", null);
        v.sha256 = o.isNull("h") ? null : o.optString("h", null);
        v.uri = o.isNull("u") ? null : o.optString("u", null);
        org.json.JSONArray sa = o.optJSONArray("src");
        if (sa != null) for (int i = 0; i < sa.length(); i++) v.sources.add(sa.optString(i));
        org.json.JSONArray r = o.optJSONArray("r");
        if (r != null) for (int i = 0; i < r.length(); i++) v.reasons.add(r.optString(i));
        org.json.JSONArray it = o.optJSONArray("it");
        if (it != null) for (int i = 0; i < it.length(); i++) { org.json.JSONObject x = it.optJSONObject(i); if (x != null) v.items.add(Item.of(x)); }
        org.json.JSONArray nt = o.optJSONArray("nt");
        if (nt != null) for (int i = 0; i < nt.length(); i++) { org.json.JSONObject x = nt.optJSONObject(i); if (x != null) v.notes.add(Item.of(x)); }
        v.headline = o.isNull("hl") ? null : o.optString("hl", null);
        v.aiNote = o.isNull("ai") ? null : o.optString("ai", null);
        v.appType = o.isNull("ty") ? null : o.optString("ty", null);
        org.json.JSONArray tr = o.optJSONArray("tr");
        if (tr != null) for (int i = 0; i < tr.length(); i++) v.trackers.add(tr.optString(i));
        v.pro = o.isNull("pro") ? null : o.optString("pro", null);
        return v;
    }

    public void raise(Level l) { if (l.ordinal() > level.ordinal()) level = l; }

    private final List<Integer> weights = new ArrayList<Integer>();

    /**
     * 2.1.6, links and messages: independent signs are combined instead of simply added
     * (100 - (100-a)(100-b)/100). One strong sign keeps its weight, several weak signs no longer pile up
     * to a "suspect" verdict, and the score never jumps to 100 without a confirmed source.
     * Apps and files keep the old additive score (their thresholds were tuned for it).
     */
    public boolean combinedScore;
    /** "confirmat" (a list/database said so) or "estimare" (Kira's own signs). Set for links and messages. */
    public String certainty;

    /** Reasons are kept strongest first, so the list and notifications always show the real cause. */
    public void add(Level l, int points, String reason) {
        raise(l);
        if (combinedScore) riskScore = Math.min(100, Math.round(100f - (100f - riskScore) * (100f - Math.max(0, Math.min(100, points))) / 100f));
        else riskScore = Math.min(100, riskScore + points);
        if (reason == null || reasons.contains(reason)) return;
        int w = l.ordinal() * 1000 + points, i = 0;
        while (i < weights.size() && weights.get(i) >= w) i++;
        reasons.add(i, reason); weights.add(i, w);
    }

    /** Risk bands shown next to the score (links and messages). */
    static String band(int score) {
        if (score >= 90) return "periculos";
        if (score >= 70) return "risc ridicat";
        if (score >= 40) return "suspect";
        if (score >= 20) return "atenție";
        return "risc scăzut";
    }

    public boolean isThreat() { return level == Level.MALWARE || level == Level.SUSPICIOUS; }

    /**
     * The seven states shown to the user (2.4.0): Curat, Atenție, Suspect, Malware confirmat (exact signature) / Malware
     * (Kira's rules), Corupt, Analiză parțială, Imposibil de analizat. "Curat" only when everything was checked.
     */
    public String levelText() {
        switch (level) {
            case MALWARE: return confirmed ? "Malware confirmat" : "MALWARE";
            case SUSPICIOUS: return "Suspect";
            case ERROR: return "Imposibil de analizat";
            default: break;
        }
        if (status == Status.UNSCANNABLE) return "Imposibil de analizat";
        if (status == Status.CORRUPT) return "Corupt";
        boolean partial = limited || status == Status.PARTIAL;
        if (level == Level.INFO) return partial && riskScore == 0 ? "Analiză parțială" : "Atenție";
        if (!partial && "message".equals(kind)) return "Nu am găsit semne clare";   // 2.5.0: a text is never proven safe
        return partial ? "Analiză parțială" : "Curat";
    }

    /**
     * Marks the analysis as incomplete and makes sure the verdict is not shown as "Curat":
     * a CLEAN verdict becomes INFO with 0 risk ("Analiză parțială" / "Corupt" / "Imposibil de analizat").
     */
    public void incomplete(Status s, String reason) {
        if (s == Status.PARTIAL) limited = true;
        if (s.ordinal() > status.ordinal()) status = s;
        if (level == Level.CLEAN) level = Level.INFO;
        if (reason != null && !reasons.contains(reason)) { reasons.add(reason); weights.add(Level.INFO.ordinal() * 1000); }
    }

    public String report() {
        StringBuilder b = new StringBuilder();
        b.append(target);
        if (detail != null && !detail.isEmpty()) b.append("\n").append(detail);
        b.append("\n\nVerdict: ").append(levelText()).append("  (risc ").append(riskScore).append("/100")
            .append(combinedScore && level != Level.ERROR ? " · " + band(riskScore) : "").append(")");
        if (certainty != null && level != Level.CLEAN && level != Level.ERROR) b.append("\nCertitudine: ").append(certainty);
        if (aiNote != null) b.append("\n").append(aiNote);
        if (sha256 != null) b.append("\nSHA-256: ").append(sha256);
        if (!reasons.isEmpty()) {
            b.append("\n");
            for (String r : reasons) b.append("\n• ").append(r);
        } else if (level == Level.CLEAN) {
            b.append("\n\nNu s-a găsit nicio semnătură sau comportament periculos cunoscut.");
        }
        if (!sources.isEmpty() && level != Level.CLEAN) {
            b.append("\n\nSursa detecției: ");
            int i = 0; for (String x : sources) { if (i++ > 0) b.append(", "); b.append(x); }
        }
        if (capabilities != null) b.append("\n\n").append(capabilities);
        if (category != null) b.append("\n\nTip: ").append(category);
        if (status == Status.CORRUPT) b.append("\n\n(Fișier corupt sau într-un format invalid: Kira nu l-a putut analiza complet. Nu înseamnă că e curat.)");
        else if (status == Status.UNSCANNABLE) b.append("\n\n(Nu a putut fi analizat. Lipsa unei detecții NU înseamnă că e curat.)");
        else if (limited || status == Status.PARTIAL) b.append("\n\n(Analiză parțială: o parte din conținut nu a putut fi citită sau verificată. Ce nu s-a verificat nu este declarat curat.)");
        return b.toString();
    }

    // ------------------------------------------------------------------ 2.6.0 plain language

    /** The verdict in plain words, for people who do not want details ("Pare în regulă", "Link periculos – nu-l deschide"). */
    public String plainHeadline() {
        if (headline != null) return headline;
        String lt = levelText();
        boolean app = "app".equals(kind), link = "link".equals(kind), msg = "message".equals(kind);
        switch (level) {
            case MALWARE:
                if (link) return "Link periculos – nu-l deschide";
                return confirmed ? "Periculos: malware confirmat" : "Periculos: pare malware";
            case SUSPICIOUS:
                if (link) return "Link suspect – nu-l deschide";
                if (msg) return "Pare o înșelătorie";
                return app ? "Suspectă – verifică dacă ai nevoie de ea" : "Suspect – nu-l deschide";
            case ERROR: return "Nu am putut verifica";
            default: break;
        }
        if (!"Curat".equals(lt) && !"Atenție".equals(lt) && !"Nu am găsit semne clare".equals(lt)) return lt;   // partial, corrupt…
        if (level == Level.INFO) return link ? "Atenție la acest link" : msg ? "Atenție la acest mesaj" : app ? "Atenție" : "Atenție la acest fișier";
        return link ? "Linkul pare în regulă" : msg ? "Nu am găsit semne de înșelătorie" : app ? "Pare în regulă" : "Fișierul pare curat";
    }

    /**
     * 2.6.0: Kira isolates a file on its own only when the malware is CONFIRMED by an exact signature (known malware hash,
     * malware certificate/package, the EICAR test file): never for "Suspect" or for Kira's own estimates, which can be wrong.
     */
    public boolean autoIsolate() {
        return level == Level.MALWARE && confirmed;
    }

    /** One short sentence that says why (the first sentence of the strongest reason). */
    public String plainSummary() {
        if (reasons.isEmpty()) return level == Level.CLEAN ? "Nu s-a găsit nicio semnătură sau comportament periculos cunoscut." : "";
        return firstSentence(reasons.get(0), 170);
    }

    /** First sentence of a text, cut at a word boundary when longer than max. */
    public static String firstSentence(String s, int max) {
        if (s == null) return "";
        int end = -1;
        for (int i = 0; i < s.length() - 1; i++) {
            char c = s.charAt(i);
            if ((c == '.' || c == '!' || c == '?') && s.charAt(i + 1) == ' ' && i > 25) { end = i + 1; break; }
        }
        String f = end > 0 ? s.substring(0, end) : s;
        if (f.length() <= max) return f;
        int sp = f.lastIndexOf(' ', max - 1);
        return f.substring(0, sp > max / 2 ? sp : max - 1) + "…";
    }
}
