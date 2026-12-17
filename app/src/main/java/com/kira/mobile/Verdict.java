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

    public String kind = "";         // "app" | "file" | "link"
    public String uri;               // file findings: where the file is

    public org.json.JSONObject toJson() {
        org.json.JSONObject o = new org.json.JSONObject();
        try {
            o.put("t", target); o.put("d", detail); o.put("l", level.name()); o.put("s", riskScore);
            o.put("r", new org.json.JSONArray(reasons)); o.put("c", capabilities); o.put("h", sha256);
            o.put("k", kind); o.put("src", new org.json.JSONArray(sources)); o.put("tier", tier); o.put("u", uri); o.put("lim", limited);
            o.put("cs", combinedScore); if (certainty != null) o.put("cert", certainty);
            o.put("st", status.name()); o.put("conf", confirmed); if (category != null) o.put("cat", category);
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
        v.confirmed = o.optBoolean("conf"); v.category = o.isNull("cat") ? null : o.optString("cat", null);
        v.sha256 = o.isNull("h") ? null : o.optString("h", null);
        v.uri = o.isNull("u") ? null : o.optString("u", null);
        org.json.JSONArray sa = o.optJSONArray("src");
        if (sa != null) for (int i = 0; i < sa.length(); i++) v.sources.add(sa.optString(i));
        org.json.JSONArray r = o.optJSONArray("r");
        if (r != null) for (int i = 0; i < r.length(); i++) v.reasons.add(r.optString(i));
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
}
