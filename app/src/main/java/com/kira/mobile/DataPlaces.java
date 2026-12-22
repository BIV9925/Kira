package com.kira.mobile;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 2.8.0 "Unde ajung datele": the companies an app is built to talk to and the country of each company.
 * Three kinds of evidence, never mixed: addresses the app really looked up (only with the web filter and the per-app
 * log on), company code found inside the app, and addresses only written in the code. Kira cannot see WHAT is sent, and
 * the country is the company's, not the server's: the texts say so. Pure Java, tested offline.
 */
final class DataPlaces {
    static final int WRITTEN = 0, CODE = 1, SEEN = 2;
    static final String UNKNOWN = "țara neconfirmată";

    static final class Place {
        final String company, country; int proof = -1; final List<String> how = new ArrayList<String>();
        Place(String company, String country) { this.company = company; this.country = country; }
    }

    private final Map<String, Place> byCompany = new LinkedHashMap<String, Place>();

    /** @param seen domains the app looked up (may be null) */
    static DataPlaces of(TrackerDetector td, TrackerDetector.Result r, Collection<String> seen) {
        DataPlaces d = new DataPlaces();
        if (seen != null) for (String h : seen) { TrackerDetector.Tracker t = td.companyOf(h); if (t != null) d.add(t, SEEN, "a căutat " + h); }
        if (r != null) {
            for (TrackerDetector.Tracker t : r.found) if (!"org.acra".equals(t.prefixes.isEmpty() ? "" : t.prefixes.get(0))) d.add(t, CODE, "cod " + t.name);
            for (TrackerDetector.Tracker t : r.services.keySet()) d.add(t, CODE, "cod " + t.name);
            for (Map.Entry<TrackerDetector.Tracker, String> e : r.addresses.entrySet()) d.add(e.getKey(), WRITTEN, "adresa " + e.getValue());
        }
        return d;
    }

    private void add(TrackerDetector.Tracker t, int proof, String how) {
        String c = t.company == null ? t.name : t.company;
        Place p = byCompany.get(c);
        if (p == null) byCompany.put(c, p = new Place(c, t.country == null ? UNKNOWN : t.country));
        if (proof < p.proof) return;                       // the strongest evidence is enough
        if (proof > p.proof) { p.proof = proof; p.how.clear(); }
        if (p.how.size() < 4) p.how.add(how);
    }

    boolean isEmpty() { return byCompany.isEmpty(); }

    List<Place> places(int atLeast) {
        List<Place> l = new ArrayList<Place>();
        for (Place p : byCompany.values()) if (p.proof >= atLeast) l.add(p);
        return l;
    }

    /** Country → companies, most companies first, unknown last. */
    private static List<Map.Entry<String, List<Place>>> countries(List<Place> l) {
        Map<String, List<Place>> m = new LinkedHashMap<String, List<Place>>();
        for (Place p : l) { if (!m.containsKey(p.country)) m.put(p.country, new ArrayList<Place>()); m.get(p.country).add(p); }
        List<Map.Entry<String, List<Place>>> out = new ArrayList<Map.Entry<String, List<Place>>>(m.entrySet());
        Collections.sort(out, new Comparator<Map.Entry<String, List<Place>>>() {
            @Override public int compare(Map.Entry<String, List<Place>> a, Map.Entry<String, List<Place>> b) {
                boolean x = a.getKey().equals(UNKNOWN), y = b.getKey().equals(UNKNOWN);
                return x != y ? (x ? 1 : -1) : b.getValue().size() - a.getValue().size();
            }
        });
        return out;
    }

    /** "Unde pot ajunge datele: SUA (5 firme), Rusia (Yandex)." or null. */
    String headline() {
        List<Place> l = places(CODE);
        boolean only = l.isEmpty();
        if (only) l = places(WRITTEN);
        if (l.isEmpty()) return null;
        StringBuilder b = new StringBuilder(only ? "În cod sunt scrise adrese ale unor firme din: " : "Unde pot ajunge datele: ");
        boolean first = true;
        for (Map.Entry<String, List<Place>> e : countries(l)) {
            if (!first) b.append(", ");
            first = false;
            int n = e.getValue().size();
            b.append(e.getKey()).append(" (").append(n == 1 ? shortName(e.getValue().get(0).company) : n + " firme").append(")");
        }
        // an address of a company from a country that is not in the list yet is worth a word
        if (!only) {
            StringBuilder more = new StringBuilder();
            for (Map.Entry<String, List<Place>> e : countries(places(WRITTEN))) {
                boolean strong = false;
                for (Place p : e.getValue()) strong |= p.proof >= CODE;
                if (strong) continue;
                if (more.length() > 0) more.append(", ");
                more.append(e.getKey()).append(" (").append(shortName(e.getValue().get(0).company)).append(e.getValue().size() > 1 ? " și altele" : "").append(")");
            }
            if (more.length() > 0) b.append(". Doar ca adresă în cod: ").append(more);
        }
        return b.append(".").toString();
    }

    private static String shortName(String c) { int i = c.indexOf(" ("); return i > 0 ? c.substring(0, i) : c; }

    static final String LIMITS = "Țara este a firmei, nu neapărat locul serverului. Kira nu vede ce date pleacă, iar legăturile făcute direct la o adresă IP nu apar aici.";

    /** Every company, by strength of evidence and country. */
    String text() {
        if (isEmpty()) return "Nu am găsit firme cunoscute de Kira în codul acestei aplicații. " + LIMITS;
        StringBuilder b = new StringBuilder();
        String[] heads = {"Doar adresă scrisă în cod (poate fi un simplu link, nu dovedește că pleacă date):", "Cod al firmei în aplicație (poate trimite date acolo):", "Căutate cu adevărat de aplicație (ultimele 7 zile):"};
        for (int proof = SEEN; proof >= WRITTEN; proof--) {
            List<Place> l = new ArrayList<Place>();
            for (Place p : byCompany.values()) if (p.proof == proof) l.add(p);
            if (l.isEmpty()) continue;
            if (b.length() > 0) b.append('\n');
            b.append(heads[proof]).append('\n');
            for (Map.Entry<String, List<Place>> e : countries(l)) for (Place p : e.getValue()) {
                b.append("• ").append(p.company).append(", ").append(p.country).append(": ");
                for (int i = 0; i < p.how.size(); i++) { if (i > 0) b.append(", "); b.append(p.how.get(i)); }
                b.append('\n');
            }
        }
        return b.append('\n').append(LIMITS).toString();
    }
}
