package com.kira.mobile;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 2.8.0: finds impostor apps: an app that calls itself "BT Pay" or "WhatsApp" but is not signed by the real maker.
 * It does not need to know the virus: only what the REAL app looks like (assets/lists/known_apps.txt: package name,
 * names under the icon and the certificate each company publishes on its own web site; see tools/known_apps.py).
 *
 * Used only for apps from outside the official stores and for APK files: inside a store the package name belongs to one
 * maker. Pure Java (no Android classes), tested offline.
 */
final class KnownApps {

    static final class App {
        final String pkg, kind, site;
        final Set<String> certs = new HashSet<String>();
        /** Display names; the ones in {@link #weak} are common words ("Signal", "Bolt"). */
        final List<String> names = new ArrayList<String>();
        final Set<String> weak = new HashSet<String>();
        App(String pkg, String kind, String site) { this.pkg = pkg; this.kind = kind; this.site = site; }
        /** Banks, wallets, crypto: a fake one steals money directly. */
        boolean money() { return "bank".equals(kind) || "crypto".equals(kind); }
        String name() { return names.isEmpty() ? pkg : names.get(0); }
    }

    enum Kind {
        /** Nothing to say: not a known name. */ NONE,
        /** Signed with the certificate published by the real maker. */ GENUINE,
        /** The real package name, but the maker's certificate is not public: Kira cannot confirm it. */ UNVERIFIED,
        /** The real package name signed by somebody else: a modified copy or a fake. */ RESIGNED,
        /** Another app that shows exactly the name of a known app. */ SAME_NAME,
        /** Known name plus words such as "update", "security", "plus", "mod". */ NAME_PLUS,
        /** Package name almost identical to the real one ("com.whatsap"). */ LOOKALIKE_PACKAGE,
        /** The name of a bank or wallet among other words ("Curs BCR Euro"): often honest, worth a look. */ MENTIONS,
        /** Weak sign only: the name is a common word. */ MAYBE
    }

    static final class Result {
        final Kind kind; final App app; final String detail;
        Result(Kind k, App a, String d) { kind = k; app = a; detail = d; }
        boolean impostor() { return kind == Kind.RESIGNED || kind == Kind.SAME_NAME || kind == Kind.NAME_PLUS || kind == Kind.LOOKALIKE_PACKAGE; }

        /** Points for the verdict (see AppScanner): money apps weigh more. */
        int points() {
            boolean m = app != null && app.money();
            switch (kind) {
                case RESIGNED: return m ? 85 : 65;
                case SAME_NAME: return m ? 80 : 55;
                case NAME_PLUS: return m ? 60 : 45;
                case LOOKALIKE_PACKAGE: return m ? 65 : 50;
                case UNVERIFIED: return 15;
                case MENTIONS: return 20;
                case MAYBE: return 10;
                default: return 0;
            }
        }

        String text() {
            if (app == null) return "";
            String n = "„" + app.name() + "”", why;
            String steal = app.money() ? " Aplicațiile false de bancă îți fură parola, codurile și banii: nu introduce nimic în ea, dezinstaleaz-o și ia aplicația reală din magazinul oficial."
                : " Dacă nu ai instalat intenționat o versiune modificată, dezinstaleaz-o și ia aplicația reală din magazinul oficial.";
            switch (kind) {
                case RESIGNED:
                    return "Aplicație impostoare: pretinde că este " + n + ", dar NU este semnată de producătorul adevărat. Cineva a modificat-o sau a copiat-o." + steal;
                case SAME_NAME:
                    return "Aplicație impostoare: folosește numele " + n + ", dar este altă aplicație (" + detail + "), nesemnată de producătorul adevărat." + steal;
                case NAME_PLUS:
                    return "Se dă drept o variantă a aplicației " + n + " („" + detail + "”), dar nu este făcută de producătorul adevărat. „Actualizările” și „versiunile speciale” trimise prin link sunt un truc des folosit." + steal;
                case LOOKALIKE_PACKAGE:
                    return "Numele tehnic (" + detail + ") imită aproape literă cu literă aplicația " + n + " (" + app.pkg + "), dar nu este ea." + steal;
                case UNVERIFIED:
                    return "Are numele tehnic al aplicației " + n + ", dar nu e instalată dintr-un magazin oficial, iar producătorul nu își publică semnătura, deci Kira nu poate confirma că e cea adevărată. Mai sigur: dezinstaleaz-o și instaleaz-o din magazin.";
                case MENTIONS:
                    return "Folosește numele " + n + " („" + detail + "”), dar nu este făcută de producătorul aplicației adevărate și nu vine dintr-un magazin oficial. Nu introduce în ea date de card, parole sau coduri.";
                case MAYBE:
                    return "Are același nume ca aplicația cunoscută " + n + ", dar e făcută de altcineva. Numele e un cuvânt obișnuit, deci poate fi o coincidență: verifică dacă e aplicația pe care o voiai.";
                default: return "";
            }
        }
    }

    private static final Result NOTHING = new Result(Kind.NONE, null, null);

    private final Map<String, App> byPackage = new HashMap<String, App>();
    private final Map<String, List<App>> byName = new HashMap<String, List<App>>();
    private final List<App> all = new ArrayList<App>();

    KnownApps(InputStream... lists) throws IOException { for (InputStream in : lists) if (in != null) load(in); }

    private void load(InputStream in) throws IOException {
        BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
        for (String line; (line = r.readLine()) != null; ) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            String[] p = line.split("\\|", -1);
            if (p.length < 4) continue;
            App a = new App(p[0].trim(), p[3].trim(), p.length > 4 ? p[4].trim() : "");
            for (String c : p[1].split(",")) if (c.trim().matches("[0-9a-fA-F]{64}")) a.certs.add(c.trim().toLowerCase(Locale.ROOT));
            for (String n : p[2].split(",")) {
                n = n.trim();
                boolean weak = n.startsWith("~");
                if (weak) n = n.substring(1);
                if (n.isEmpty()) continue;
                a.names.add(n);
                String k = key(n);
                if (k.isEmpty()) continue;
                if (weak) a.weak.add(k);
                List<App> l = byName.get(k);
                if (l == null) byName.put(k, l = new ArrayList<App>());
                l.add(a);
            }
            App before = byPackage.put(a.pkg.toLowerCase(Locale.ROOT), a);
            if (before != null) {               // a Knowledge Pack replaced the bundled line
                all.remove(before);
                for (List<App> l : byName.values()) l.remove(before);
            }
            all.add(a);
        }
    }

    int size() { return all.size(); }
    List<App> all() { return Collections.unmodifiableList(all); }
    App byPackage(String pkg) { return pkg == null ? null : byPackage.get(pkg.toLowerCase(Locale.ROOT)); }

    /** Words added to a famous name to make people install a fake ("BCR Update", "WhatsApp Gold"). */
    private static final Set<String> BAIT = new HashSet<String>(java.util.Arrays.asList(
        "update", "updater", "actualizare", "actualizat", "nou", "noua", "new", "security", "securitate", "secure", "protect", "protectie", "verify", "verificare",
        "token", "auth", "autentificare", "confirmare", "support", "suport", "asistenta", "bonus", "premiu", "voucher", "gold", "plus", "pro", "premium", "vip",
        "mod", "gb", "unlocked", "hack", "free", "gratis", "app", "apk", "mobile", "mobil", "official", "oficial", "2026", "2027", "v2", "client", "login", "plati", "card", "romania", "ro",
        "reactivare", "reactiveaza", "reactivate", "deblocare", "unlock", "validare", "validate", "restore", "restaurare", "recuperare", "recovery", "rambursare", "refund", "colet", "coletul",
        "livrare", "delivery", "tracking", "plata", "payment", "taxa", "amenda", "alerta", "alert", "antifrauda", "protectia", "siguranta", "safe", "shield", "id", "kyc", "reward", "rewards",
        "castig", "castiga", "cadou", "gift", "investitii", "invest", "actiuni", "wallet", "beta", "lite", "latest", "original", "2028", "v3", "ios", "android", "web", "online"));

    /** @param certs SHA-256 of the signing certificates (hex, any case) */
    Result check(String pkg, String label, Collection<String> certs) {
        if (pkg == null) return NOTHING;
        Set<String> mine = new HashSet<String>();
        for (String c : certs) if (c != null) mine.add(c.toLowerCase(Locale.ROOT));

        App same = byPackage(pkg);
        if (same != null) {
            if (same.certs.isEmpty()) return new Result(Kind.UNVERIFIED, same, pkg);
            return new Result(intersects(same.certs, mine) ? Kind.GENUINE : Kind.RESIGNED, same, pkg);
        }
        // any other app of the same maker (same certificate) may use the name: "Revolut" test builds, regional versions…
        String key = key(label);
        List<App> named = byName.get(key);
        if (named != null) {
            App weak = null, strong = null;
            for (App a : named) {
                if (intersects(a.certs, mine)) return new Result(Kind.GENUINE, a, pkg);
                if (a.weak.contains(key)) weak = a; else if (strong == null) strong = a;
            }
            if (strong != null) return new Result(Kind.SAME_NAME, strong, pkg);
            if (weak != null) return new Result(Kind.MAYBE, weak, pkg);
        }
        App plus = namePlus(label);
        if (plus != null && !intersects(plus.certs, mine)) return new Result(Kind.NAME_PLUS, plus, label.trim());
        App near = lookalike(pkg);
        if (near != null && !intersects(near.certs, mine)) return new Result(Kind.LOOKALIKE_PACKAGE, near, pkg);
        App said = mentioned(label);
        if (said != null && !intersects(said.certs, mine)) return new Result(Kind.MENTIONS, said, label.trim());
        return NOTHING;
    }

    private static boolean intersects(Set<String> a, Set<String> b) { for (String x : a) if (b.contains(x)) return true; return false; }

    /** "BCR – Actualizare securitate": a known name and nothing but bait words around it. */
    private App namePlus(String label) {
        if (label == null) return null;
        List<String> w = words(label);
        if (w.size() < 2 || w.size() > 7) return null;
        for (int len = Math.min(4, w.size() - 1); len >= 1; len--) for (int i = 0; i + len <= w.size(); i++) {
            StringBuilder b = new StringBuilder();
            for (int j = i; j < i + len; j++) b.append(w.get(j));
            List<App> l = byName.get(b.toString());
            if (l == null) continue;
            boolean onlyBait = true;
            for (int j = 0; j < w.size() && onlyBait; j++) if ((j < i || j >= i + len) && !BAIT.contains(w.get(j))) onlyBait = false;
            if (!onlyBait) continue;
            for (App a : l) if (!a.weak.contains(b.toString())) return a;
        }
        return null;
    }

    /** A bank or wallet named anywhere in the title, whatever the other words are. */
    private App mentioned(String label) {
        List<String> w = words(label);
        if (w.size() < 2 || w.size() > 9) return null;
        for (int len = Math.min(4, w.size() - 1); len >= 1; len--) for (int i = 0; i + len <= w.size(); i++) {
            StringBuilder b = new StringBuilder();
            for (int j = i; j < i + len; j++) b.append(w.get(j));
            List<App> l = byName.get(b.toString());
            if (l != null) for (App a : l) if (a.money() && !a.weak.contains(b.toString())) return a;
        }
        return null;
    }

    /** One or two letters away from a real package name, or the real name with letters swapped for look-alikes. */
    private App lookalike(String pkg) {
        String p = pkg.toLowerCase(Locale.ROOT);
        if (p.length() < 10) return null;
        for (App a : all) {
            String q = a.pkg.toLowerCase(Locale.ROOT);
            if (q.length() < 10 || Math.abs(q.length() - p.length()) > 1) continue;
            if (distance(p, q, 1) <= 1) return a;
        }
        return null;
    }

    /** Edit distance (swap of two neighbours counts as one), stops early above max. */
    static int distance(String a, String b, int max) {
        int n = a.length(), m = b.length();
        int[] pp = new int[m + 1], p = new int[m + 1], c = new int[m + 1];
        for (int j = 0; j <= m; j++) p[j] = j;
        for (int i = 1; i <= n; i++) {
            c[0] = i;
            int best = c[0];
            for (int j = 1; j <= m; j++) {
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                c[j] = Math.min(Math.min(c[j - 1], p[j]) + 1, p[j - 1] + cost);
                if (i > 1 && j > 1 && a.charAt(i - 1) == b.charAt(j - 2) && a.charAt(i - 2) == b.charAt(j - 1)) c[j] = Math.min(c[j], pp[j - 2] + 1);
                best = Math.min(best, c[j]);
            }
            if (best > max) return max + 1;
            int[] t = pp; pp = p; p = c; c = t;
        }
        return p[m];
    }

    // ------------------------------------------------------------------ names

    /** Letters that look like Latin ones (Cyrillic, Greek) and digits used as letters. */
    private static final String FROM = "авеиіјкмнорстухѕԁԛԝӏɑαβειοκνρτυχμηʟɢɪℓǀ", TO = "abeuijkmhopctyxsdqwlaabeiokvptuxunlgill";

    /** One comparable form: no accents, no invisible characters, look-alike letters turned into Latin ones, letters and digits only. */
    static String key(String label) {
        StringBuilder b = new StringBuilder();
        for (String w : words(label)) b.append(w);
        return b.toString();
    }

    static List<String> words(String label) {
        List<String> out = new ArrayList<String>();
        if (label == null) return out;
        String s = Normalizer.normalize(label, Normalizer.Form.NFKD).toLowerCase(Locale.ROOT);
        StringBuilder w = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            int type = Character.getType(c);
            if (type == Character.NON_SPACING_MARK || type == Character.FORMAT) continue;   // accents, zero-width characters
            int f = FROM.indexOf(c);
            if (f >= 0) c = TO.charAt(f);
            if (c == '\'' || c == '\u2019' || c == '.') continue;                             // Home'Bank, OLX.ro
            if (Character.isLetterOrDigit(c)) w.append(c);
            else if (c == '&' || c == '<' || c == '+') w.append(c);
            else if (w.length() > 0) { out.add(w.toString()); w.setLength(0); }
        }
        if (w.length() > 0) out.add(w.toString());
        // "Wh4tsApp", "Rev0lut": digits inside a word that also has letters are read as the letters they imitate
        for (int i = 0; i < out.size(); i++) {
            String x = out.get(i);
            if (x.length() < 4 || !x.matches(".*[a-z].*[0-9].*[a-z].*")) continue;
            out.set(i, x.replace('0', 'o').replace('1', 'l').replace('3', 'e').replace('4', 'a').replace('5', 's'));
        }
        return out;
    }
}
