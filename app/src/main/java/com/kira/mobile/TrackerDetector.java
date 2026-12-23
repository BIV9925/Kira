package com.kira.mobile;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * 2.6.0: finds third-party tracker SDKs (ads, analytics, profiling) inside an APK, offline.
 * Every Java class compiled into an app keeps its full name in classes*.dex ("Lcom/appsflyer/AppsFlyerLib;").
 * Kira reads the class list of each dex file and matches the package names against assets/lists/trackers.txt
 * (Kira's own list; the idea is the one of the Exodus Privacy project). Nothing is executed and nothing leaves the phone.
 * Pure Java (no Android classes), so the offline tests check it on the computer.
 */
public final class TrackerDetector {

    public static final class Tracker {
        public final String name, category;
        public final List<String> prefixes = new ArrayList<String>(), domains = new ArrayList<String>();
        /** 2.8.0: who is behind it and the company's country (assets/lists/data_places.txt); null when not confirmed. */
        public String company, country;
        Tracker(String name, String category) { this.name = name; this.category = category; }
        @Override public String toString() { return name + " (" + category + ")"; }
    }

    public static final class Result {
        public final List<Tracker> found = new ArrayList<Tracker>();
        /** Class names that matched, one example per tracker (for the Pro report). */
        public final Map<String, String> evidence = new LinkedHashMap<String, String>();
        /** 2.8.0: other companies whose code is inside (maps, chat, servers): not trackers, but data can go there. Example class. */
        public final Map<Tracker, String> services = new LinkedHashMap<Tracker, String>();
        /** 2.8.0: known company addresses written in the code (an address alone does not prove that data is sent). Example host. */
        public final Map<Tracker, String> addresses = new LinkedHashMap<Tracker, String>();
        public int dexFiles, classes;
        /** Part of the code could not be read (too big / damaged): absence of a tracker is then not certain. */
        public boolean limited;
        public boolean has(String category) { for (Tracker t : found) if (t.category.equals(category)) return true; return false; }
        /** "reclame: Google AdMob, AppLovin; analiză: …", grouped by category in list order. */
        public String grouped() {
            Map<String, List<String>> g = new LinkedHashMap<String, List<String>>();
            for (Tracker t : found) { if (!g.containsKey(t.category)) g.put(t.category, new ArrayList<String>()); g.get(t.category).add(t.name); }
            StringBuilder b = new StringBuilder();
            for (Map.Entry<String, List<String>> e : g.entrySet()) {
                if (b.length() > 0) b.append("; ");
                b.append(e.getKey()).append(": ");
                for (int i = 0; i < e.getValue().size(); i++) { if (i > 0) b.append(", "); b.append(e.getValue().get(i)); }
            }
            return b.toString();
        }
    }

    private final List<Tracker> all = new ArrayList<Tracker>();
    private final Map<String, Tracker> byPrefix = new HashMap<String, Tracker>();
    private final Map<String, Tracker> byDomain = new HashMap<String, Tracker>();

    /** Services from data_places.txt that are not trackers. */
    private final List<Tracker> services = new ArrayList<Tracker>();
    private final Map<String, Tracker> servicePrefix = new HashMap<String, Tracker>(), serviceDomain = new HashMap<String, Tracker>();
    static final String SERVICE = "serviciu";

    /** 2.8.0: with the companies and countries behind the names. */
    public TrackerDetector(InputStream list, InputStream places) throws IOException {
        this(list);
        BufferedReader r = new BufferedReader(new InputStreamReader(places, StandardCharsets.UTF_8));
        for (String line; (line = r.readLine()) != null; ) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            String[] p = line.split("\\|", -1);
            if (p.length < 3) continue;
            Tracker t = byName(p[0].trim());
            if (t == null) {
                services.add(t = new Tracker(p[0].trim(), SERVICE));
                if (p.length > 3) for (String x : p[3].split(",")) { x = x.trim(); if (!x.isEmpty()) { t.prefixes.add(x); servicePrefix.put(x, t); } }
                if (p.length > 4) for (String x : p[4].split(",")) { x = x.trim().toLowerCase(Locale.ROOT); if (!x.isEmpty()) { t.domains.add(x); serviceDomain.put(x, t); } }
            }
            t.company = p[1].trim(); t.country = p[2].trim();
        }
    }

    Tracker byName(String name) {
        for (Tracker t : all) if (t.name.equals(name)) return t;
        for (Tracker t : services) if (t.name.equals(name)) return t;
        return null;
    }

    public TrackerDetector(InputStream list) throws IOException {
        BufferedReader r = new BufferedReader(new InputStreamReader(list, StandardCharsets.UTF_8));
        for (String line; (line = r.readLine()) != null; ) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            String[] p = line.split("\\|", -1);
            if (p.length < 3) continue;
            Tracker t = new Tracker(p[0].trim(), p[1].trim());
            for (String x : p[2].split(",")) { x = x.trim(); if (!x.isEmpty()) { t.prefixes.add(x); byPrefix.put(x, t); } }
            if (p.length > 3) for (String x : p[3].split(",")) {
                x = x.trim().toLowerCase(Locale.ROOT); if (!x.isEmpty()) { t.domains.add(x); byDomain.put(x, t); }
            }
            all.add(t);
        }
    }

    public List<Tracker> all() { return Collections.unmodifiableList(all); }
    public int size() { return all.size(); }

    /** Tracker that owns a Java class or package name ("com.appsflyer.internal.X"); the longest listed prefix wins. */
    public Tracker forClass(String javaName) { return byClass(javaName, byPrefix); }

    private static Tracker byClass(String n, Map<String, Tracker> map) {
        while (true) {
            Tracker t = map.get(n);
            if (t != null) return t;
            int dot = n.lastIndexOf('.');
            if (dot <= 0) return null;
            n = n.substring(0, dot);
        }
    }

    /** Tracker company behind a domain the phone looked up ("t.appsflyer.com" → AppsFlyer), or null. */
    public Tracker forDomain(String host) { return byHost(host, byDomain); }

    /** 2.8.0: any known company behind a domain, tracker or not. */
    public Tracker companyOf(String host) { Tracker t = byHost(host, byDomain); return t != null ? t : byHost(host, serviceDomain); }

    private static Tracker byHost(String host, Map<String, Tracker> map) {
        if (host == null) return null;
        String h = host.toLowerCase(Locale.ROOT);
        while (true) {
            Tracker t = map.get(h);
            if (t != null) return t;
            int dot = h.indexOf('.');
            if (dot < 0 || h.indexOf('.', dot + 1) < 0) return null;   // stop at the registrable part ("example.com")
            h = h.substring(dot + 1);
        }
    }

    /** Max. bytes of dex read from one APK (big games have 100+ MB of code; what is not read is marked "limited"). */
    public static final long MAX_DEX_BYTES = 192L * 1024 * 1024;
    private static final int MAX_ONE_DEX = 96 * 1024 * 1024;

    public Result scanApk(File apk) { return scanApks(Collections.singletonList(apk)); }

    /** Reads classes*.dex from the APK and its other parts (split APKs) and returns the trackers found, in list order. */
    public Result scanApks(List<File> apks) {
        Result res = new Result();
        Map<Tracker, String> hits = new HashMap<Tracker, String>();
        long budget = MAX_DEX_BYTES;
        for (File apk : apks) budget = scanApk(apk, res, hits, budget);
        for (Tracker t : all) if (hits.containsKey(t)) { res.found.add(t); res.evidence.put(t.name, hits.get(t)); }
        return res;
    }

    /** @return how many bytes of code may still be read */
    private long scanApk(File apk, Result res, Map<Tracker, String> hits, long budget) {
        try (ZipFile zip = new ZipFile(apk)) {
            Enumeration<? extends ZipEntry> en = zip.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                String n = e.getName();
                if (n.indexOf('/') >= 0 || !n.startsWith("classes") || !n.endsWith(".dex")) continue;
                if (e.getSize() > MAX_ONE_DEX || e.getSize() > budget) { res.limited = true; continue; }
                byte[] dex;
                try (InputStream in = zip.getInputStream(e)) { dex = readAll(in, (int) Math.min(MAX_ONE_DEX, budget)); }
                catch (Exception ex) { res.limited = true; continue; }
                if (dex == null) { res.limited = true; continue; }
                budget -= dex.length;
                res.dexFiles++;
                scanDex(dex, res, hits);
            }
        } catch (Exception e) { res.limited = true; }
        return budget;
    }

    /** Same, for dex bytes already in memory (tests, nested code). */
    public Result scanDex(byte[] dex) {
        Result res = new Result();
        Map<Tracker, String> hits = new HashMap<Tracker, String>();
        res.dexFiles = 1;
        scanDex(dex, res, hits);
        for (Tracker t : all) if (hits.containsKey(t)) { res.found.add(t); res.evidence.put(t.name, hits.get(t)); }
        return res;
    }

    private void scanDex(byte[] dex, Result res, Map<Tracker, String> hits) {
        List<String> types = dexClassNames(dex);
        if (types == null) { res.limited = true; return; }
        res.classes += types.size();
        Map<String, Tracker> pkgCache = new HashMap<String, Tracker>(), serviceCache = new HashMap<String, Tracker>();
        for (String d : types) {
            // "Lcom/appsflyer/internal/Foo;" → package "com.appsflyer.internal"
            int slash = d.lastIndexOf('/');
            if (slash < 2) continue;
            String pkg = d.substring(1, slash).replace('/', '.');
            Tracker t;
            if (pkgCache.containsKey(pkg)) t = pkgCache.get(pkg);
            else { t = forClass(pkg); pkgCache.put(pkg, t); }
            if (t != null && !hits.containsKey(t)) hits.put(t, d.substring(1, d.length() - 1).replace('/', '.'));
            if (t == null && !servicePrefix.isEmpty()) {
                if (serviceCache.containsKey(pkg)) continue;
                Tracker s = byClass(pkg, servicePrefix);
                serviceCache.put(pkg, s);
                if (s != null && !res.services.containsKey(s)) res.services.put(s, d.substring(1, d.length() - 1).replace('/', '.'));
            }
        }
        if (!services.isEmpty()) addresses(dex, res);
    }

    /** Hosts of known companies among the texts of the code ("https://api.example.com/v1" → api.example.com). */
    private void addresses(byte[] b, Result res) {
        int count = u32(b, 0x38), off = u32(b, 0x3C);
        StringBuilder host = new StringBuilder();
        for (int i = 0; i < count; i++) {
            int p = u32(b, off + 4 * i);
            if (p < 0 || p >= b.length) continue;
            while (p < b.length && (b[p] & 0x80) != 0) p++;
            p++;
            host.setLength(0);
            boolean dot = false;
            for (int end = Math.min(b.length, p + 600); p < end; p++) {
                int c = b[p] & 0xff;
                if (c >= 'A' && c <= 'Z') c += 32;
                if (c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.') { host.append((char) c); dot |= c == '.'; continue; }
                if (dot) address(host, res);
                host.setLength(0); dot = false;
                if (c == 0) break;
            }
        }
    }

    private void address(StringBuilder host, Result res) {
        int n = host.length();
        while (n > 0 && host.charAt(n - 1) == '.') n--;
        if (n < 5 || n > 253) return;
        String h = host.substring(host.charAt(0) == '.' ? 1 : 0, n);
        Tracker t = companyOf(h);
        if (t != null && !res.addresses.containsKey(t)) res.addresses.put(t, h);
    }

    /**
     * Class descriptors ("Lpkg/Name;") of a dex file, from its type table. Only the header, the string table and the
     * type table are read; null when the bytes are not a dex file.
     */
    public static List<String> dexClassNames(byte[] b) {
        if (b == null || b.length < 0x70 || b[0] != 'd' || b[1] != 'e' || b[2] != 'x' || b[3] != '\n') return null;
        int stringsSize = u32(b, 0x38), stringsOff = u32(b, 0x3C), typesSize = u32(b, 0x40), typesOff = u32(b, 0x44);
        if (stringsSize < 0 || typesSize < 0 || stringsOff < 0 || typesOff < 0 || (long) typesOff + 4L * typesSize > b.length || (long) stringsOff + 4L * stringsSize > b.length) return null;
        List<String> out = new ArrayList<String>(typesSize);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < typesSize; i++) {
            int idx = u32(b, typesOff + 4 * i);
            if (idx < 0 || idx >= stringsSize) continue;
            int p = u32(b, stringsOff + 4 * idx);
            if (p < 0 || p >= b.length) continue;
            while (p < b.length && (b[p] & 0x80) != 0) p++;   // skip the uleb128 length
            p++;
            if (p >= b.length || b[p] != 'L') continue;      // arrays and primitive types are not classes
            sb.setLength(0);
            while (p < b.length && b[p] != 0) { sb.append((char) (b[p] & 0xff)); p++; }   // package names are ASCII
            if (sb.length() > 2 && sb.charAt(sb.length() - 1) == ';') out.add(sb.toString());
        }
        return out;
    }

    private static int u32(byte[] b, int o) {
        return (b[o] & 0xff) | (b[o + 1] & 0xff) << 8 | (b[o + 2] & 0xff) << 16 | (b[o + 3] & 0xff) << 24;
    }

    private static byte[] readAll(InputStream in, int max) throws IOException {
        ByteArrayOutputStream o = new ByteArrayOutputStream(1 << 20);
        byte[] buf = new byte[1 << 16];
        int total = 0;
        for (int n; (n = in.read(buf)) > 0; ) {
            total += n;
            if (total > max) return null;
            o.write(buf, 0, n);
        }
        return o.toByteArray();
    }

    /** Plain-language meaning of each category, for the simple view. */
    public static String explain(String category) {
        switch (category) {
            case "reclame": return "afișează reclame și trimite firmelor de reclame date despre telefon și despre ce faci în aplicație";
            case "profilare": return "urmărește de unde ai venit și ce faci în aplicație, ca să-ți facă un profil de marketing";
            case "analiză": return "trimite statistici despre cum folosești aplicația";
            case "înregistrare ecran": return "poate înregistra ce faci pe ecran (atingeri, ecrane) pentru dezvoltatori";
            case "rapoarte de blocare": return "când aplicația se blochează, trimite producătorului ce s-a întâmplat, ca să repare problema (de obicei inofensiv)";
            case "locație": return "colectează locația ta pentru firme de date și reclame";
            case "social": return "conectare sau distribuire prin rețele sociale (rețeaua află că folosești aplicația)";
            case "identificare": return "citește ID-ul de reclame al telefonului (te recunoaște între aplicații)";
            default: return "trimite date unei firme terțe";
        }
    }

    /** Categories that mean "data goes to advertising / profiling companies". */
    public static boolean adLike(String category) {
        return "reclame".equals(category) || "profilare".equals(category) || "locație".equals(category) || "înregistrare ecran".equals(category);
    }

    /** Unique category names of a result, in list order. */
    public static Set<String> categories(List<Tracker> found) {
        Set<String> s = new LinkedHashSet<String>();
        for (Tracker t : found) s.add(t.category);
        return s;
    }
}
