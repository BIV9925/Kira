package com.kira.mobile;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 2.4.0: "YARA-lite", a small offline engine for a documented SUBSET of the YARA rule language, written in Java.
 * The real YARA library (BSD-3-Clause) is native C code; it cannot be compiled in Kira's phone build (no Android NDK
 * in Termux/proot) and would add a native attack surface, so Kira reads the common part of the language itself.
 *
 * Supported:
 *   rule Name [: tags] { meta: ... strings: ... condition: ... }      (comments // and /* *&#47; too)
 *   text strings  $a = "text"  with the modifiers nocase, ascii, wide (escapes \" \\ \n \r \t \xNN)
 *   hex strings   $b = { 4D 5A 90 00 }   (exact bytes only)
 *   conditions    and, or, not, ( ), true, false, $a, #a > 2, $a at 0, any/all/N of them, any/all/N of ($a, $s*),
 *                 filesize < 2MB, uint8/uint16/uint32/uint16be/uint32be(offset) == 0x..., comparisons == != < > <= >=
 *   meta keys used by Kira: description, severity (malware | suspicious | info), scope (file | apk | any), category
 * NOT supported (the rule is rejected with a clear error, never matched approximately):
 *   regular expressions /.../, hex wildcards ?? jumps [..] alternatives ( | ), fullword, xor, base64, private/global
 *   rules, modules (import "pe"), for..of loops, @a[i], !a, entrypoint, math on strings.
 * Only the first bytes of a file are searched (same budget as Kira's other rules); "filesize" is the real size,
 * and uint() reads only the first 256 bytes.
 */
public final class YaraLite {

    public static final class Rule {
        public String name, description = "", severity = "suspicious", scope = "any", category;
        final List<Str> strings = new ArrayList<Str>();
        Node condition;
    }

    static final class Str {
        final String id; final List<byte[]> variants = new ArrayList<byte[]>(); final boolean nocase;
        int index;
        Str(String id, boolean nocase) { this.id = id; this.nocase = nocase; }
    }

    /** Problems found while reading the rules (each broken rule is skipped). */
    public final List<String> errors = new ArrayList<String>();
    private final List<Rule> rules = new ArrayList<Rule>();
    private final List<Str> allStrings = new ArrayList<Str>();
    private Automaton exact, folded;

    public YaraLite(InputStream... sources) {
        for (InputStream in : sources) {
            if (in == null) continue;
            try { parse(readAll(in)); } catch (Exception e) { errors.add("citire: " + e.getMessage()); }
        }
        build();
    }

    public YaraLite(String source) { parse(source); build(); }

    public int size() { return rules.size(); }
    public List<Rule> all() { return rules; }

    private static String readAll(InputStream in) throws Exception {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        byte[] buf = new byte[8192]; int n;
        while ((n = in.read(buf)) > 0) b.write(buf, 0, n);
        return new String(b.toByteArray(), StandardCharsets.UTF_8);
    }

    // ================================================================== matching

    /** Bytes of one file (or archive entry). Feed the content, then ask which rules matched. */
    public final class Scanner {
        private final int[] count = new int[allStrings.size()];
        private final long[] first = new long[allStrings.size()];
        private int stExact, stFolded;
        private long offset;
        Scanner() { Arrays.fill(first, -1); }

        public void feed(byte[] data, int len) {
            if (len <= 0) return;
            if (exact != null) stExact = exact.run(data, len, stExact, false, offset, count, first);
            if (folded != null) stFolded = folded.run(data, len, stFolded, true, offset, count, first);
            offset += len;
        }

        /** 2.6.1: the next bytes come from another place of the file (sampled reading of big files):
         *  no string may run across the gap, and "at"/offset conditions keep the real position. */
        public void jumpTo(long fileOffset) { stExact = 0; stFolded = 0; offset = fileOffset; }

        public List<Rule> matches(long filesize, byte[] head, int headLen) {
            Ctx c = new Ctx(); c.count = count; c.first = first; c.filesize = filesize; c.head = head; c.headLen = headLen;
            List<Rule> out = new ArrayList<Rule>();
            for (Rule r : rules) {
                c.rule = r;
                try { if (r.condition.eval(c) != 0) out.add(r); } catch (RuntimeException ignored) { /* reads outside the header etc.: no match */ }
            }
            return out;
        }
    }

    public Scanner newScanner() { return new Scanner(); }

    static final class Ctx { int[] count; long[] first; long filesize; byte[] head; int headLen; Rule rule; }

    /** Aho-Corasick over bytes; "folded" lower-cases ASCII letters of both patterns and data. */
    private static final class Automaton {
        int[] next; int[][] outs; int[] lens; int[] owner;
        int run(byte[] data, int len, int st, boolean fold, long base, int[] count, long[] first) {
            final int[] nx = next; final int[][] out = outs;
            for (int i = 0; i < len; i++) {
                int b = data[i] & 255;
                if (fold && b >= 'A' && b <= 'Z') b += 32;
                st = nx[(st << 8) | b];
                int[] o = out[st];
                if (o != null) for (int k : o) {
                    int s = owner[k];
                    if (count[s] < 100000) count[s]++;
                    if (first[s] < 0) first[s] = base + i - lens[k] + 1;
                }
            }
            return st;
        }
    }

    private void build() {
        List<byte[]> ex = new ArrayList<byte[]>(), fo = new ArrayList<byte[]>();
        List<Integer> exOwner = new ArrayList<Integer>(), foOwner = new ArrayList<Integer>();
        for (Str s : allStrings) for (byte[] v : s.variants) {
            if (v.length == 0) continue;
            if (s.nocase) { fo.add(fold(v)); foOwner.add(s.index); } else { ex.add(v); exOwner.add(s.index); }
        }
        exact = ex.isEmpty() ? null : automaton(ex, exOwner);
        folded = fo.isEmpty() ? null : automaton(fo, foOwner);
    }

    private static byte[] fold(byte[] v) {
        byte[] o = v.clone();
        for (int i = 0; i < o.length; i++) if (o[i] >= 'A' && o[i] <= 'Z') o[i] += 32;
        return o;
    }

    private static Automaton automaton(List<byte[]> pats, List<Integer> owners) {
        List<int[]> go = new ArrayList<int[]>();
        List<List<Integer>> out = new ArrayList<List<Integer>>();
        go.add(row()); out.add(null);
        for (int p = 0; p < pats.size(); p++) {
            int st = 0;
            for (byte bb : pats.get(p)) {
                int b = bb & 255;
                if (go.get(st)[b] < 0) { go.get(st)[b] = go.size(); go.add(row()); out.add(null); }
                st = go.get(st)[b];
            }
            if (out.get(st) == null) out.set(st, new ArrayList<Integer>());
            out.get(st).add(p);
        }
        int n = go.size();
        int[] fail = new int[n];
        int[] next = new int[n * 256];
        java.util.ArrayDeque<Integer> q = new java.util.ArrayDeque<Integer>();
        for (int b = 0; b < 256; b++) { int t = go.get(0)[b]; if (t < 0) next[b] = 0; else { next[b] = t; fail[t] = 0; q.add(t); } }
        while (!q.isEmpty()) {
            int r = q.poll();
            if (out.get(fail[r]) != null) { if (out.get(r) == null) out.set(r, new ArrayList<Integer>()); out.get(r).addAll(out.get(fail[r])); }
            for (int b = 0; b < 256; b++) {
                int t = go.get(r)[b];
                if (t < 0) next[(r << 8) | b] = next[(fail[r] << 8) | b];
                else { next[(r << 8) | b] = t; fail[t] = next[(fail[r] << 8) | b]; q.add(t); }
            }
        }
        Automaton a = new Automaton();
        a.next = next; a.outs = new int[n][];
        for (int i = 0; i < n; i++) {
            List<Integer> l = out.get(i);
            if (l == null) continue;
            java.util.LinkedHashSet<Integer> u = new java.util.LinkedHashSet<Integer>(l);
            a.outs[i] = new int[u.size()]; int k = 0; for (int x : u) a.outs[i][k++] = x;
        }
        a.lens = new int[pats.size()]; a.owner = new int[pats.size()];
        for (int i = 0; i < pats.size(); i++) { a.lens[i] = pats.get(i).length; a.owner[i] = owners.get(i); }
        return a;
    }

    private static int[] row() { int[] r = new int[256]; Arrays.fill(r, -1); return r; }

    // ================================================================== parsing

    private static final class Tok {
        final String t; final int line;
        Tok(String t, int line) { this.t = t; this.line = line; }
        @Override public String toString() { return t; }
    }

    private static final class ParseError extends RuntimeException { ParseError(String m) { super(m); } }

    /** Splits the source into tokens; strings and hex blocks stay one token each. */
    private static List<Tok> lex(String s) {
        List<Tok> out = new ArrayList<Tok>();
        int i = 0, line = 1, n = s.length();
        while (i < n) {
            char c = s.charAt(i);
            if (c == '\n') { line++; i++; continue; }
            if (Character.isWhitespace(c)) { i++; continue; }
            if (c == '/' && i + 1 < n && s.charAt(i + 1) == '/') { while (i < n && s.charAt(i) != '\n') i++; continue; }
            if (c == '/' && i + 1 < n && s.charAt(i + 1) == '*') {
                int e = s.indexOf("*/", i + 2); if (e < 0) e = n - 2;
                for (int k = i; k < e; k++) if (s.charAt(k) == '\n') line++;
                i = e + 2; continue;
            }
            if (c == '"') {
                int j = i + 1; StringBuilder b = new StringBuilder("\"");
                while (j < n && s.charAt(j) != '"') { if (s.charAt(j) == '\\' && j + 1 < n) { b.append(s.charAt(j)); j++; } if (s.charAt(j) == '\n') line++; b.append(s.charAt(j)); j++; }
                b.append('"'); out.add(new Tok(b.toString(), line)); i = j + 1; continue;
            }
            if (c == '/' ) { // a regular expression string: kept as one token so it can be rejected cleanly
                int j = i + 1; while (j < n && s.charAt(j) != '/' && s.charAt(j) != '\n') { if (s.charAt(j) == '\\') j++; j++; }
                out.add(new Tok("/" + (j < n ? s.substring(i + 1, j) : "") + "/", line)); i = Math.min(n, j + 1);
                while (i < n && Character.isLetter(s.charAt(i))) i++;
                continue;
            }
            if (c == '{' && isHexStart(out)) {
                int e = s.indexOf('}', i); if (e < 0) e = n - 1;
                String body = s.substring(i, e + 1);
                for (int k = 0; k < body.length(); k++) if (body.charAt(k) == '\n') line++;
                out.add(new Tok(body, line)); i = e + 1; continue;
            }
            if (Character.isLetterOrDigit(c) || c == '_' || c == '$' || c == '#' || c == '@' || c == '!') {
                int j = i + 1;
                while (j < n && (Character.isLetterOrDigit(s.charAt(j)) || s.charAt(j) == '_' || s.charAt(j) == '*' || s.charAt(j) == '.')) j++;
                out.add(new Tok(s.substring(i, j), line)); i = j; continue;
            }
            if (i + 1 < n) {
                String two = s.substring(i, i + 2);
                if (two.equals("==") || two.equals("!=") || two.equals("<=") || two.equals(">=") || two.equals("..")) { out.add(new Tok(two, line)); i += 2; continue; }
            }
            out.add(new Tok(String.valueOf(c), line)); i++;
        }
        return out;
    }

    /** "{" after "=" in a strings section is a hex string; elsewhere it opens a rule body. */
    private static boolean isHexStart(List<Tok> out) { return !out.isEmpty() && out.get(out.size() - 1).t.equals("="); }

    private int strIndexBase;

    private void parse(String source) {
        List<Tok> toks = lex(source);
        int i = 0;
        while (i < toks.size()) {
            String t = toks.get(i).t;
            if (t.equals("import") || t.equals("include")) { errors.add("rândul " + toks.get(i).line + ": „" + t + "” nu este suportat (modulele YARA nu există în YARA-lite)"); i += 2; continue; }
            if (t.equals("private") || t.equals("global")) { errors.add("rândul " + toks.get(i).line + ": regulile „" + t + "” nu sunt suportate"); i = skipRule(toks, i); continue; }
            if (!t.equals("rule")) { errors.add("rândul " + toks.get(i).line + ": aștept „rule”, am găsit „" + t + "”"); i++; continue; }
            int start = i;
            int end = skipRule(toks, i);
            try {
                Rule r = parseRule(toks.subList(start, end));
                for (Rule x : rules) if (x.name.equals(r.name)) throw new ParseError("regula " + r.name + " există deja");
                for (Str s : r.strings) { s.index = allStrings.size(); allStrings.add(s); }
                rules.add(r);
            } catch (RuntimeException e) {                    // also "\x" + letters and other text that is not what the grammar expects: only this rule is lost
                errors.add("regula " + (start + 1 < toks.size() ? toks.get(start + 1).t : "?") + " (rândul " + toks.get(start).line + "): " + (e instanceof ParseError ? e.getMessage() : "scrisă greșit (" + e.getMessage() + ")"));
            }
            i = end;
        }
    }

    /** Index just after the closing brace of the rule that starts at i. */
    private static int skipRule(List<Tok> toks, int i) {
        while (i < toks.size() && !toks.get(i).t.equals("{")) i++;
        int depth = 0;
        for (; i < toks.size(); i++) {
            if (toks.get(i).t.equals("{")) depth++;
            else if (toks.get(i).t.equals("}")) { depth--; if (depth == 0) return i + 1; }
        }
        return toks.size();
    }

    private Rule parseRule(List<Tok> t) {
        Rule r = new Rule();
        if (t.size() < 4) throw new ParseError("regulă incompletă");
        r.name = t.get(1).t;
        if (!r.name.matches("[A-Za-z_][A-Za-z0-9_]{0,127}")) throw new ParseError("nume invalid");
        int i = 2;
        if (t.get(i).t.equals(":")) { i++; while (i < t.size() && !t.get(i).t.equals("{")) i++; }
        if (i >= t.size() || !t.get(i).t.equals("{")) throw new ParseError("lipsește „{”");
        i++;
        int end = t.size() - 1;              // the closing brace
        if (!t.get(end).t.equals("}")) throw new ParseError("lipsește „}”");
        String section = null;
        int condStart = -1;
        Map<String, Str> byId = new LinkedHashMap<String, Str>();
        while (i < end) {
            String x = t.get(i).t;
            if ((x.equals("meta") || x.equals("strings") || x.equals("condition")) && i + 1 < end && t.get(i + 1).t.equals(":")) {
                section = x; i += 2;
                if (x.equals("condition")) { condStart = i; break; }
                continue;
            }
            if ("meta".equals(section)) {
                if (i + 2 >= end || !t.get(i + 1).t.equals("=")) throw new ParseError("meta greșit lângă „" + x + "”");
                String val = t.get(i + 2).t;
                if (val.startsWith("\"")) val = unescape(val.substring(1, val.length() - 1));
                String k = x.toLowerCase(Locale.ROOT);
                if (k.equals("description")) r.description = val;
                else if (k.equals("severity")) r.severity = val.toLowerCase(Locale.ROOT);
                else if (k.equals("scope")) r.scope = val.toLowerCase(Locale.ROOT);
                else if (k.equals("category")) r.category = val;
                i += 3; continue;
            }
            if ("strings".equals(section)) {
                if (!x.startsWith("$") || i + 2 >= end || !t.get(i + 1).t.equals("=")) throw new ParseError("șir greșit lângă „" + x + "”");
                String id = x.substring(1);
                if (id.isEmpty() || byId.containsKey(id)) throw new ParseError("identificator de șir invalid sau repetat: " + x);
                String val = t.get(i + 2).t;
                i += 3;
                boolean nocase = false, wide = false, ascii = false;
                while (i < end && t.get(i).t.matches("[a-z0-9]+") && !t.get(i).t.equals("condition")) {
                    String m = t.get(i).t;
                    if (m.equals("nocase")) nocase = true;
                    else if (m.equals("wide")) wide = true;
                    else if (m.equals("ascii")) ascii = true;
                    else throw new ParseError("modificatorul „" + m + "” nu este suportat în YARA-lite");
                    i++;
                }
                Str s = new Str(id, nocase);
                if (val.startsWith("\"")) {
                    byte[] raw = unescapeBytes(val.substring(1, val.length() - 1));
                    if (raw.length == 0) throw new ParseError("șir gol: " + x);
                    if (!wide || ascii) s.variants.add(raw);
                    if (wide) { byte[] w = new byte[raw.length * 2]; for (int k = 0; k < raw.length; k++) w[2 * k] = raw[k]; s.variants.add(w); }
                } else if (val.startsWith("{")) {
                    if (nocase || wide) throw new ParseError("modificatori pe șir hex: nesuportat");
                    s.variants.add(hex(val));
                } else if (val.startsWith("/")) {
                    throw new ParseError("expresiile regulate (/.../) nu sunt suportate în YARA-lite");
                } else throw new ParseError("valoare de șir necunoscută pentru " + x);
                byId.put(id, s);
                continue;
            }
            throw new ParseError("conținut neașteptat „" + x + "”");
        }
        if (condStart < 0) throw new ParseError("lipsește „condition:”");
        r.strings.addAll(byId.values());
        CondParser cp = new CondParser(t.subList(condStart, end), byId);
        r.condition = cp.expr();
        if (cp.pos != cp.t.size()) throw new ParseError("condiție neînțeleasă lângă „" + cp.t.get(cp.pos).t + "”");
        if (!r.severity.matches("malware|suspicious|info")) throw new ParseError("severity trebuie să fie malware, suspicious sau info");
        if (!r.scope.matches("file|apk|any")) throw new ParseError("scope trebuie să fie file, apk sau any");
        return r;
    }

    private static byte[] hex(String body) {
        String h = body.substring(1, body.length() - 1).replaceAll("\\s+", "");
        if (h.matches(".*[?\\[\\]()|~].*")) throw new ParseError("șirurile hex cu ??, salturi [..] sau alternative nu sunt suportate în YARA-lite");
        if (h.isEmpty() || h.length() % 2 != 0 || !h.matches("[0-9A-Fa-f]+")) throw new ParseError("șir hex invalid");
        byte[] out = new byte[h.length() / 2];
        for (int i = 0; i < out.length; i++) out[i] = (byte) Integer.parseInt(h.substring(2 * i, 2 * i + 2), 16);
        return out;
    }

    private static String unescape(String s) { return new String(unescapeBytes(s), StandardCharsets.UTF_8); }

    private static byte[] unescapeBytes(String s) {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                char d = s.charAt(++i);
                if (d == 'n') b.write('\n'); else if (d == 'r') b.write('\r'); else if (d == 't') b.write('\t');
                else if (d == 'x' && i + 2 < s.length()) { b.write(Integer.parseInt(s.substring(i + 1, i + 3), 16)); i += 2; }
                else b.write(d);
            } else {
                byte[] u = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
                b.write(u, 0, u.length);
            }
        }
        return b.toByteArray();
    }

    // ================================================================== conditions

    interface Node { long eval(Ctx c); }

    private static final class CondParser {
        final List<Tok> t; int pos; final Map<String, Str> strs;
        CondParser(List<Tok> t, Map<String, Str> strs) { this.t = t; this.strs = strs; }

        String peek() { return pos < t.size() ? t.get(pos).t : ""; }
        String next() { if (pos >= t.size()) throw new ParseError("condiție incompletă"); return t.get(pos++).t; }
        void expect(String s) { String x = next(); if (!x.equals(s)) throw new ParseError("aștept „" + s + "”, am găsit „" + x + "”"); }

        Node expr() {
            Node left = and();
            while (peek().equals("or")) { next(); final Node a = left, b = and(); left = new Node() { public long eval(Ctx c) { return a.eval(c) != 0 || b.eval(c) != 0 ? 1 : 0; } }; }
            return left;
        }

        Node and() {
            Node left = unary();
            while (peek().equals("and")) { next(); final Node a = left, b = unary(); left = new Node() { public long eval(Ctx c) { return a.eval(c) != 0 && b.eval(c) != 0 ? 1 : 0; } }; }
            return left;
        }

        Node unary() {
            if (peek().equals("not")) { next(); final Node a = unary(); return new Node() { public long eval(Ctx c) { return a.eval(c) == 0 ? 1 : 0; } }; }
            return comparison();
        }

        Node comparison() {
            Node left = primary();
            String op = peek();
            if (op.equals("==") || op.equals("!=") || op.equals("<") || op.equals(">") || op.equals("<=") || op.equals(">=")) {
                next();
                final Node a = left, b = primary(); final String o = op;
                return new Node() { public long eval(Ctx c) {
                    long x = a.eval(c), y = b.eval(c);
                    boolean r = o.equals("==") ? x == y : o.equals("!=") ? x != y : o.equals("<") ? x < y : o.equals(">") ? x > y : o.equals("<=") ? x <= y : x >= y;
                    return r ? 1 : 0;
                } };
            }
            return left;
        }

        Node primary() {
            String x = next();
            if (x.equals("(")) { Node e = expr(); expect(")"); return e; }
            if (x.equals("true")) return constant(1);
            if (x.equals("false")) return constant(0);
            if (x.equals("filesize")) return new Node() { public long eval(Ctx c) { return c.filesize; } };
            if (x.matches("uint(8|16|32)(be)?")) {
                expect("(");
                final Node off = expr();
                expect(")");
                final int bytes = x.contains("32") ? 4 : x.contains("16") ? 2 : 1; final boolean be = x.endsWith("be");
                return new Node() { public long eval(Ctx c) {
                    long o = off.eval(c);
                    if (o < 0 || o + bytes > c.headLen) throw new IllegalStateException("outside header");
                    long v = 0;
                    for (int k = 0; k < bytes; k++) {
                        long b = c.head[(int) o + k] & 255;
                        v |= be ? b << (8 * (bytes - 1 - k)) : b << (8 * k);
                    }
                    return v;
                } };
            }
            if (x.equals("any") || x.equals("all") || x.matches("\\d+")) {
                if (peek().equals("of")) return ofExpr(x);
                if (x.matches("\\d+")) return number(x);
                throw new ParseError("„" + x + "” trebuie urmat de „of”");
            }
            if (x.startsWith("0x") || x.matches("\\d+(KB|MB)")) return number(x);
            if (x.startsWith("#")) {
                final Str s = str(x.substring(1));
                return new Node() { public long eval(Ctx c) { return c.count[s.index]; } };
            }
            if (x.startsWith("$")) {
                final Str s = str(x.substring(1));
                if (peek().equals("at")) {
                    next(); final Node at = primary();
                    return new Node() { public long eval(Ctx c) { return c.first[s.index] >= 0 && c.first[s.index] == at.eval(c) ? 1 : 0; } };
                }
                if (peek().equals("in")) throw new ParseError("„$x in (a..b)” nu este suportat în YARA-lite");
                return new Node() { public long eval(Ctx c) { return c.count[s.index] > 0 ? 1 : 0; } };
            }
            throw new ParseError("„" + x + "” nu este suportat în YARA-lite");
        }

        Node ofExpr(String quant) {
            expect("of");
            final List<Str> set = new ArrayList<Str>();
            if (peek().equals("them")) { next(); set.addAll(strs.values()); }
            else {
                expect("(");
                while (true) {
                    String it = next();
                    if (!it.startsWith("$")) throw new ParseError("în listă se acceptă doar $șiruri");
                    String id = it.substring(1);
                    if (id.endsWith("*")) {
                        String pre = id.substring(0, id.length() - 1); boolean any = false;
                        for (Str s : strs.values()) if (s.id.startsWith(pre)) { set.add(s); any = true; }
                        if (!any) throw new ParseError("niciun șir nu începe cu $" + pre);
                    } else set.add(str(id));
                    String sep = next();
                    if (sep.equals(")")) break;
                    if (!sep.equals(",")) throw new ParseError("aștept „,” sau „)”");
                }
            }
            if (set.isEmpty()) throw new ParseError("„of” fără șiruri");
            final int need = quant.equals("all") ? set.size() : quant.equals("any") ? 1 : Integer.parseInt(quant);
            return new Node() { public long eval(Ctx c) {
                int got = 0; for (Str s : set) if (c.count[s.index] > 0) got++;
                return got >= need ? 1 : 0;
            } };
        }

        Str str(String id) {
            Str s = strs.get(id);
            if (s == null) throw new ParseError("șirul $" + id + " nu este definit");
            return s;
        }

        static Node constant(final long v) { return new Node() { public long eval(Ctx c) { return v; } }; }

        static Node number(String x) {
            long v;
            try {
                if (x.startsWith("0x")) v = Long.parseLong(x.substring(2), 16);
                else if (x.endsWith("KB")) v = Long.parseLong(x.substring(0, x.length() - 2)) * 1024;
                else if (x.endsWith("MB")) v = Long.parseLong(x.substring(0, x.length() - 2)) * 1024 * 1024;
                else v = Long.parseLong(x);
            } catch (NumberFormatException e) { throw new ParseError("număr invalid: " + x); }
            return constant(v);
        }
    }

    /** For tests and the pack validator: true when every rule of the text loads. */
    static List<String> validate(String source) { return new YaraLite(source).errors; }
}
