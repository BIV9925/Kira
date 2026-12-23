package com.kira.mobile;

import android.content.Context;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Tiny offline pattern engine (YARA-like, literal strings only). */
public final class ContentRules {
    public static final class Rule {
        public final String id, severity, description, scope;
        final String[] all, any, with;
        Rule(String id, String severity, String description, String[] all, String[] any, String[] with, String scope) {
            this.id = id; this.severity = severity; this.description = description; this.all = all; this.any = any; this.with = with; this.scope = scope;
        }
    }

    /**
     * Accumulates which literals were seen across several chunks (e.g. classes.dex, classes2.dex).
     * 2.1.4: Aho-Corasick automaton over bytes, ASCII case-insensitive. One pass, no temporary strings:
     * the old version built a lower-case String of every 1 MB chunk, which made the garbage collector
     * stop the whole app (screen included) on phones that scan many apps in full (e.g. GrapheneOS).
     */
    public final class Matcher {
        private final boolean[] seen = new boolean[litArr.length];
        /** 3.0.0: in which file each literal was met first, so that the report can say what was found and where. */
        private final String[] place = new String[litArr.length];
        private String current;
        private int state;
        /** Name of the file whose bytes come next ("lib/arm64-v8a/libx.so"). */
        public void source(String name) { current = name; reset(); }
        public void feed(byte[] data, int len) {
            if (len <= 0 || next == null) return;
            int st = state;
            final int[] nx = next; final int[][] out = outs; final boolean[] sn = seen;
            for (int i = 0; i < len; i++) {
                int b = data[i] & 255;
                if (b >= 'A' && b <= 'Z') b += 32;
                st = nx[(st << 8) | b];
                int[] o = out[st];
                if (o != null) for (int k : o) if (!sn[k]) { sn[k] = true; place[k] = current; }
            }
            state = st;
        }
        /** Call between two unrelated streams so that a literal cannot start in one and end in the other. */
        public void reset() { state = 0; }
        public List<Rule> matches() {
            Set<String> got = new HashSet<String>();
            for (int i = 0; i < seen.length; i++) if (seen[i]) got.add(litArr[i]);
            List<Rule> out = new ArrayList<Rule>();
            for (Rule r : rules) {
                boolean ok = r.all.length > 0 || r.any.length > 0;
                for (String a : r.all) if (!got.contains(a)) { ok = false; break; }
                if (ok && r.any.length > 0) ok = oneOf(r.any, got);
                if (ok && r.with.length > 0) ok = oneOf(r.with, got);
                if (ok) out.add(r);
            }
            return out;
        }
        private boolean oneOf(String[] group, Set<String> got) {
            for (String a : group) if (got.contains(a)) return true;
            return false;
        }
        /** „word” în file, for the literals of this rule that were met (at most three). */
        public String evidence(Rule r) {
            StringBuilder b = new StringBuilder();
            int n = 0;
            for (String[] g : new String[][]{r.all, r.any, r.with}) for (String a : g) for (int i = 0; i < litArr.length && n < 3; i++) {
                if (!seen[i] || !litArr[i].equals(a)) continue;
                if (n++ > 0) b.append(", ");
                b.append('„').append(a).append('”');
                if (place[i] != null) b.append(" în ").append(place[i]);
            }
            return b.toString();
        }
    }

    // automaton (built once, read-only afterwards)
    private String[] litArr = new String[0];
    private int[] next;          // state * 256 + byte -> state
    private int[][] outs;        // state -> indexes of literals ending here

    private void build() {
        List<String> lits = new ArrayList<String>();
        for (String l : literals) {
            boolean ok = !l.isEmpty();
            for (int i = 0; i < l.length() && ok; i++) if (l.charAt(i) > 255) ok = false;  // can never match bytes read as ISO-8859-1
            if (ok) lits.add(l);
        }
        litArr = lits.toArray(new String[0]);
        List<int[]> go = new ArrayList<int[]>();
        List<List<Integer>> out = new ArrayList<List<Integer>>();
        go.add(newRow()); out.add(null);
        for (int li = 0; li < litArr.length; li++) {
            int st = 0;
            for (int i = 0; i < litArr[li].length(); i++) {
                int b = litArr[li].charAt(i);
                if (b >= 'A' && b <= 'Z') b += 32;
                if (go.get(st)[b] < 0) { go.get(st)[b] = go.size(); go.add(newRow()); out.add(null); }
                st = go.get(st)[b];
            }
            if (out.get(st) == null) out.set(st, new ArrayList<Integer>());
            out.get(st).add(li);
        }
        int n = go.size();
        int[] fail = new int[n];
        next = new int[n * 256];
        java.util.ArrayDeque<Integer> q = new java.util.ArrayDeque<Integer>();
        for (int b = 0; b < 256; b++) {
            int t = go.get(0)[b];
            if (t < 0) next[b] = 0; else { next[b] = t; fail[t] = 0; q.add(t); }
        }
        while (!q.isEmpty()) {
            int r = q.poll();
            if (out.get(fail[r]) != null) {
                if (out.get(r) == null) out.set(r, new ArrayList<Integer>());
                out.get(r).addAll(out.get(fail[r]));
            }
            for (int b = 0; b < 256; b++) {
                int t = go.get(r)[b];
                if (t < 0) next[(r << 8) | b] = next[(fail[r] << 8) | b];
                else { next[(r << 8) | b] = t; fail[t] = next[(fail[r] << 8) | b]; q.add(t); }
            }
        }
        outs = new int[n][];
        for (int i = 0; i < n; i++) {
            List<Integer> l = out.get(i);
            if (l == null) continue;
            Set<Integer> uniq = new java.util.LinkedHashSet<Integer>(l);
            outs[i] = new int[uniq.size()];
            int k = 0; for (int x : uniq) outs[i][k++] = x;
        }
    }

    private static int[] newRow() { int[] r = new int[256]; java.util.Arrays.fill(r, -1); return r; }

    private static ContentRules instance;
    private final List<Rule> rules = new ArrayList<Rule>();
    private final Set<String> literals = new LinkedHashSet<String>();
    private final Set<String> disabled = new HashSet<String>();
    private String version = "0";

    public static synchronized ContentRules get(Context c) {
        if (instance == null) instance = new ContentRules(c.getApplicationContext());
        return instance;
    }

    public static synchronized void reload(Context c) { instance = new ContentRules(c.getApplicationContext()); yaraInstance = null; }

    private static YaraLite yaraInstance;

    /** 2.4.0: YARA-lite rules bundled in assets/rules/yara plus those of the installed Knowledge Pack. */
    public static synchronized YaraLite yara(Context c) {
        if (yaraInstance == null) {
            List<InputStream> in = new ArrayList<InputStream>();
            try {
                String[] names = c.getAssets().list("rules/yara");
                if (names != null) for (String n : names) if (n.endsWith(".yar") || n.endsWith(".yara")) in.add(c.getAssets().open("rules/yara/" + n));
                for (File f : KnowledgePacks.activeFiles(c, "rules/yara/")) in.add(new FileInputStream(f));
                yaraInstance = new YaraLite(in.toArray(new InputStream[0]));
                Set<String> off = KnowledgePacks.disabledRules(c);
                for (java.util.Iterator<YaraLite.Rule> it = yaraInstance.all().iterator(); it.hasNext(); ) if (off.contains(it.next().name)) it.remove();
            } catch (Exception e) {
                yaraInstance = new YaraLite();
            } finally {
                for (InputStream x : in) try { x.close(); } catch (Exception ignored) {}
            }
        }
        return yaraInstance;
    }

    private ContentRules(Context c) {
        try (InputStream in = c.getAssets().open("rules/kira_rules.txt")) { load(in); } catch (Exception ignored) {}
        // 2.4.0: rules from the installed Knowledge Pack (replace bundled rules with the same id, or switch them off)
        File extra = KnowledgePacks.activeFile(c, "rules/content_rules.txt");
        if (extra != null) try (InputStream in = new FileInputStream(extra)) { load(in); } catch (Exception ignored) {}
        disabled.addAll(KnowledgePacks.disabledRules(c));
        for (java.util.Iterator<Rule> it = rules.iterator(); it.hasNext(); ) if (disabled.contains(it.next().id)) it.remove();
        build();
        int h = rules.size();
        for (Rule r : rules) h = h * 31 + (r.id + r.severity + r.scope + r.with.length).hashCode();
        version = Integer.toHexString(literals.hashCode() * 31 + h);
    }

    /** Test constructor: rules from a stream, no Android context. */
    ContentRules(InputStream rulesFile) {
        try { load(rulesFile); } catch (Exception ignored) {}
        build();
    }

    private void load(InputStream in) throws Exception {
        BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
        String line;
        while ((line = r.readLine()) != null) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            String[] p = line.split("\\|");
            if (p.length >= 2 && "off".equalsIgnoreCase(p[1].trim())) {      // "ID|off" switches a rule off (Knowledge Pack exceptions)
                String off = p[0].trim(); disabled.add(off);
                for (java.util.Iterator<Rule> it = rules.iterator(); it.hasNext(); ) if (it.next().id.equals(off)) it.remove();
                continue;
            }
            if (p.length < 5) continue;
            String[] all = parse(p[3], "all="), any = parse(p[4], "any="), with = new String[0];
            String scope = "any";
            for (int i = 5; i < p.length; i++) {
                String x = p[i].trim();
                if (x.startsWith("with=")) with = parse(x, "with="); else scope = x.replace("scope=", "");
            }
            String id = p[0].trim();
            for (java.util.Iterator<Rule> it = rules.iterator(); it.hasNext(); ) if (it.next().id.equals(id)) it.remove();
            rules.add(new Rule(id, p[1].trim().toLowerCase(Locale.ROOT), p[2].trim(), all, any, with, scope));
            for (String s : all) literals.add(s);
            for (String s : any) literals.add(s);
            for (String s : with) literals.add(s);
        }
    }

    private static String[] parse(String part, String prefix) {
        String s = part.trim();
        if (s.startsWith(prefix)) s = s.substring(prefix.length());
        if (s.isEmpty()) return new String[0];
        List<String> out = new ArrayList<String>();
        for (String x : s.split(";;")) { String t = x.trim().toLowerCase(Locale.ROOT); if (!t.isEmpty()) out.add(t); }
        return out.toArray(new String[0]);
    }

    public Matcher newMatcher() { return new Matcher(); }
    public List<Rule> all() { return rules; }
    public String version() { return version; }
    public int size() { return rules.size(); }
}
