package com.kira.mobile;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 2.9.0: what a document, a shortcut or a script would DO when it is opened: the links inside it, a remote template, a page that
 * asks for the card, a script that downloads and runs something. Found in the scan trial of 2.8.0: these files were "Curat".
 * Pure Java, no Android: the files are only read as text, nothing in them is ever opened, run or downloaded.
 */
final class FileClues {
    private FileClues() {}

    static final class Finding {
        final Verdict.Level level; final int points; final String text;
        /** YARA rule that says the same thing: when it already matched, one line is enough. */
        String same;
        Finding(Verdict.Level level, int points, String text) { this.level = level; this.points = points; this.text = text; }
    }

    static final class Result {
        final List<Finding> findings = new ArrayList<Finding>();
        /** Addresses written in the file, to be judged by the link engine (offline). */
        final Set<String> links = new LinkedHashSet<String>();
        private void add(Verdict.Level l, int p, String t) { findings.add(new Finding(l, p, t)); }
        private void suspect(int p, String t) { add(Verdict.Level.SUSPICIOUS, p, t); }
        private void like(String yara) { if (!findings.isEmpty()) findings.get(findings.size() - 1).same = yara; }
        private void note(int p, String t) { add(Verdict.Level.INFO, p, t); }
    }

    static final int MAX_BYTES = 4 * 1024 * 1024, MAX_LINKS = 40;
    private static final int I = Pattern.CASE_INSENSITIVE;

    private static final Pattern WANTED = Pattern.compile(
        ".*\\.(?:html?|xhtml|shtml|mht|mhtml|svg|url|webloc|desktop|ics|vcf|eml|pdf|rels|doc|xls|ppt|dot|xlt|rtf|bin|sh|bash|zsh|command|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|lnk|reg)$", I);

    /** Is it worth reading the content of this file a second time? */
    static boolean wants(String name, byte[] head, int n) {
        if (name != null && WANTED.matcher(name).matches()) return !name.toLowerCase(Locale.ROOT).endsWith(".bin") || ole(head, n);
        return ole(head, n) || starts(head, n, "%PDF") || starts(head, n, "#!");
    }

    private static boolean starts(byte[] h, int n, String s) {
        if (n < s.length()) return false;
        for (int i = 0; i < s.length(); i++) if (h[i] != s.charAt(i)) return false;
        return true;
    }

    /** Old Office format (.doc, .xls), also used by vbaProject.bin. */
    private static boolean ole(byte[] h, int n) { return n >= 4 && (h[0] & 255) == 0xD0 && (h[1] & 255) == 0xCF && h[2] == 0x11 && (h[3] & 255) == 0xE0; }

    // ------------------------------------------------------------------ file name

    private static final Pattern DIRECTION = Pattern.compile("[\\u202A-\\u202E\\u2066-\\u2069]");
    private static final Pattern PROGRAM_EXT = Pattern.compile(".*\\.(?:exe|scr|com|pif|bat|cmd|msi|vbs|vbe|js|jse|wsf|hta|lnk|ps1|apk|xapk|apks|jar|sh|dex)\\s*$", I);

    /** A name that looks different from what it is ("factura" + invisible sign + "gpj.exe" is shown as "facturaexe.jpg"). */
    static Finding name(String name) {
        if (name == null || !DIRECTION.matcher(name).find()) return null;
        boolean program = PROGRAM_EXT.matcher(DIRECTION.matcher(name).replaceAll("")).matches();
        return program ? new Finding(Verdict.Level.SUSPICIOUS, 70, "Numele conține un semn invizibil care întoarce literele, ca un program să pară poză sau document. Nume adevărat: „" + DIRECTION.matcher(name).replaceAll("") + "”.")
            : new Finding(Verdict.Level.INFO, 10, "Numele conține un semn invizibil de direcție a scrisului. Poate fi folosit ca să ascundă tipul real al fișierului.");
    }

    // ------------------------------------------------------------------ content

    static Result look(String name, byte[] data, int len) {
        Result r = new Result();
        if (len <= 0) return r;
        String low = name == null ? "" : name.toLowerCase(Locale.ROOT);
        String ext = low.substring(low.lastIndexOf('.') + 1);
        if (starts(data, len, "%PDF")) { pdf(data, len, r); return r; }
        if (ole(data, len)) { oldOffice(data, len, r); return r; }
        String t = text(data, len);
        String head = t.substring(0, Math.min(t.length(), 2000)).toLowerCase(Locale.ROOT);
        if (ext.equals("rels")) office(t, r);
        else if (ext.equals("rtf")) links(t, r);
        else if (ext.equals("url") || ext.equals("webloc") || ext.equals("desktop")) shortcut(t, r);
        else if (ext.equals("ics") || ext.equals("vcf")) links(t.replaceAll("\\r?\\n[ \\t]", ""), r);
        else if (ext.equals("eml") || ext.equals("mht") || ext.equals("mhtml")) mail(t, r);
        else if (ext.equals("svg")) svg(t, r);
        else if (ext.matches("s?html?|xhtml")) page(t, r);
        else if (ext.equals("lnk")) windowsLink(t, r);
        else if (ext.matches("sh|bash|zsh|command") || head.startsWith("#!")) shell(t, r);
        else if (ext.matches("bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|reg")) { windowsScript(t, ext, r); if (ext.equals("hta")) page(t, r); }
        return r;
    }

    /** Latin letters survive every encoding used here; UTF-16 text (Windows) is squeezed to one byte per letter. */
    private static String text(byte[] d, int n) {
        int zeros = 0, look = Math.min(n, 4096);
        for (int i = 0; i < look; i++) if (d[i] == 0) zeros++;
        if (zeros > look / 5) return squeeze(d, n);
        return new String(d, 0, n, StandardCharsets.UTF_8);
    }

    private static String squeeze(byte[] d, int n) {
        StringBuilder b = new StringBuilder(n / 2 + 16);
        for (int i = 0; i < n; i++) if (d[i] != 0) b.append((char) (d[i] & 255));
        return b.toString();
    }

    private static void links(String t, Result r) {
        for (String u : LinkAnalyzer.extractUrls(t)) link(u, r);
    }

    private static void link(String u, Result r) {
        u = u.trim().replace("&amp;", "&");
        String l = u.toLowerCase(Locale.ROOT);
        if (r.links.size() < MAX_LINKS && (l.startsWith("http://") || l.startsWith("https://"))) r.links.add(u);
    }

    // -------- PDF

    private static final Pattern PDF_URI = Pattern.compile("/URI\\s*\\(((?:\\\\.|[^)\\\\]){4,2000})\\)", Pattern.DOTALL);
    private static final Pattern PDF_HEX = Pattern.compile("/URI\\s*<([0-9A-Fa-f\\s]{8,4000})>");
    private static final Pattern PDF_LAUNCH = Pattern.compile("/S\\s*/Launch\\b");

    private static void pdf(byte[] d, int n, Result r) {
        String raw = new String(d, 0, n, StandardCharsets.ISO_8859_1);
        pdfLinks(raw, r);
        // newer PDFs keep the links in compressed parts
        long total = 0;
        int at = 0;
        for (int parts = 0; parts < 600 && r.links.size() < MAX_LINKS && total < 16L * 1024 * 1024; parts++) {
            int s = raw.indexOf("stream", at);
            if (s < 0) break;
            at = s + 6;
            if (s >= 3 && raw.startsWith("end", s - 3)) continue;
            String dict = raw.substring(Math.max(0, s - 400), s);
            int open = dict.lastIndexOf(" obj");
            if (open >= 0) dict = dict.substring(open);
            if (!dict.contains("FlateDecode") || dict.contains("/Image") || dict.contains("/FontFile") || dict.contains("/Length1")) continue;
            int from = s + 6;
            if (from < n && d[from] == '\r') from++;
            if (from < n && d[from] == '\n') from++;
            byte[] out = inflate(d, from, n);
            total += out.length;
            pdfLinks(new String(out, StandardCharsets.ISO_8859_1), r);
        }
    }

    private static void pdfLinks(String t, Result r) {
        Matcher m = PDF_URI.matcher(t);
        while (m.find()) link(m.group(1).replaceAll("\\\\(.)", "$1"), r);
        m = PDF_HEX.matcher(t);
        while (m.find()) {
            String h = m.group(1).replaceAll("\\s", "");
            StringBuilder b = new StringBuilder();
            for (int i = 0; i + 1 < h.length(); i += 2) b.append((char) Integer.parseInt(h.substring(i, i + 2), 16));
            link(b.toString(), r);
        }
        if (r.findings.isEmpty() && PDF_LAUNCH.matcher(t).find()) r.suspect(40, "PDF-ul încearcă să pornească un program când este deschis. Un document obișnuit nu are nevoie de asta.");
        if (!r.findings.isEmpty()) r.like("Kira_PDF_Launch_Action");
    }

    private static byte[] inflate(byte[] d, int from, int to) {
        java.util.zip.Inflater z = new java.util.zip.Inflater();
        java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream();
        try {
            z.setInput(d, from, to - from);
            byte[] b = new byte[16384];
            int k;
            while (o.size() < 1024 * 1024 && (k = z.inflate(b)) > 0) o.write(b, 0, k);
        } catch (Exception ignored) { /* what was read is enough */ } finally { z.end(); }
        return o.toByteArray();
    }

    // -------- Office

    private static final Pattern REL = Pattern.compile("<Relationship\\b[^>]{0,4000}>", I);
    private static final Pattern TARGET = Pattern.compile("\\bTarget\\s*=\\s*[\"']([^\"']{4,3000})[\"']", I);
    private static final Pattern AUTO_RUN = Pattern.compile("auto_?(?:open|exec|close)|(?:document|workbook)_(?:open|beforeclose|activate)", I);
    private static final Pattern RUNS_CODE = Pattern.compile("powershell|wscript|cmd(?:\\.exe)? ?/c|urldownloadtofile|xmlhttp|adodb\\.stream|mshta|\\bshell\\b|createobject", I);

    private static void office(String t, Result r) {
        Matcher m = REL.matcher(t);
        while (m.find()) {
            String rel = m.group();
            if (!rel.toLowerCase(Locale.ROOT).contains("external")) continue;
            Matcher g = TARGET.matcher(rel);
            if (!g.find()) continue;
            String type = rel.toLowerCase(Locale.ROOT), to = g.group(1);
            boolean web = to.toLowerCase(Locale.ROOT).matches("(?s)(?:https?:|file:|\\\\\\\\|mhtml:).*");
            if (web && (type.contains("attachedtemplate") || type.contains("/oleobject") || type.contains("/frame")))
                r.suspect(60, "Documentul aduce singur un șablon sau un obiect de pe internet când este deschis (" + ContentAnalyzer.abbreviate(to) + "). Așa se strecoară cod ascuns: nu îl deschide pe calculator.");
            link(to, r);
        }
    }

    private static void oldOffice(byte[] d, int n, Result r) {
        String t = squeeze(d, n);
        boolean vba = t.contains("_VBA_PROJECT") || t.contains("VB_Name") || t.contains("Attribut");
        if (!vba) { for (String u : LinkAnalyzer.extractUrls(t.length() > 400000 ? t.substring(0, 400000) : t)) if (!u.contains("schemas.")) link(u, r); return; }
        if (AUTO_RUN.matcher(t).find() && RUNS_CODE.matcher(t).find())
            r.suspect(50, "Documentul are un macro care pornește singur și poate rula comenzi pe calculator. Nu apăsa „Activează conținutul”: așa se răspândesc virușii prin facturi false.");
        else { r.note(10, "Documentul conține macro-uri (cod VBA). Nu activa macro-urile dacă nu știi sigur de unde vine."); r.like("Kira_Office_OLE_Macro"); }
    }

    // -------- shortcuts, mail, calendar

    private static final Pattern SHORTCUT = Pattern.compile("(?im)^\\s*(?:URL|URL\\[\\$e\\])\\s*=\\s*(\\S+)|<string>([^<]+)</string>");

    private static void shortcut(String t, Result r) {
        Matcher m = SHORTCUT.matcher(t);
        while (m.find()) link(m.group(1) != null ? m.group(1) : m.group(2), r);
        if (Pattern.compile("(?im)^\\s*(?:URL|IconFile|WorkingDirectory)\\s*=\\s*(?:file:)?[\\\\/]{2,}[^\\\\/]").matcher(t).find())
            r.suspect(45, "Scurtătura deschide un fișier de pe alt calculator din internet, nu o pagină web.");
        Matcher x = Pattern.compile("(?m)^Exec\\s*=\\s*(.+)$").matcher(t);
        if (x.find() && PIPE.matcher(x.group(1)).find()) r.suspect(50, "Scurtătura descarcă și pornește un program.");
    }

    private static final Pattern ATTACHED = Pattern.compile("(?:file)?name\\*?\\s*=\\s*\"?(?:utf-8'')?([^\"\\r\\n;]{1,200})", I);
    private static final Pattern B64_PART = Pattern.compile("content-transfer-encoding:\\s*base64[^\\n]*\\n(?:[^\\n]+\\n)*\\r?\\n((?:[A-Za-z0-9+/=]{4,200}\\r?\\n?)+)", I);

    private static void mail(String t, Result r) {
        String body = t.replaceAll("=\\r?\\n", "").replace("=3D", "=").replace("=3d", "=");
        links(body, r);
        Matcher b = B64_PART.matcher(t);
        for (int i = 0; i < 6 && b.find(); i++) {
            try {
                byte[] d = java.util.Base64.getMimeDecoder().decode(b.group(1));
                String part = new String(d, 0, Math.min(d.length, 1 << 20), StandardCharsets.UTF_8);
                if (part.indexOf('\0') < 0) links(part, r);
            } catch (Exception ignored) { /* not text */ }
        }
        Matcher a = ATTACHED.matcher(t);
        while (a.find()) {
            String n = a.group(1).trim();
            if (ContentAnalyzer.DOUBLE_EXT.matcher(n).matches()) { r.suspect(50, "E-mailul are atașat un program care se dă drept document: „" + ContentAnalyzer.abbreviate(n) + "”."); break; }
            if (PROGRAM_EXT.matcher(n).matches()) { r.note(20, "E-mailul are atașat un program: „" + ContentAnalyzer.abbreviate(n) + "”. Nu îl deschide dacă nu îl așteptai."); break; }
        }
    }

    // -------- web pages

    private static final Pattern TITLE = Pattern.compile("<title[^>]*>([^<]{1,200})", I);
    private static final Pattern ACTION = Pattern.compile("<form\\b[^>]*?\\baction\\s*=\\s*[\"']?([^\"'\\s>]{1,2000})", I);
    private static final Pattern REFRESH = Pattern.compile("<meta[^>]+http-equiv\\s*=\\s*[\"']?refresh[^>]+url\\s*=\\s*[\"']?([^\"'\\s>]+)", I);
    private static final Pattern FIELD = Pattern.compile("<input\\b|<form\\b|contenteditable", I);
    private static final Pattern CARD_NUMBER = Pattern.compile("num[aă]r(?:ul)?\\s*(?:de\\s*)?card|card\\s*num(?:ber|ar)|cardnumber|cc-?number|numarcard|card_?no\\b", I);
    private static final Pattern CARD_CODE = Pattern.compile("\\bcvv2?\\b|\\bcvc2?\\b|cod(?:ul)?\\s+de\\s+securitate|security\\s*code|cc-csc", I);
    private static final Pattern SECRET = Pattern.compile("type\\s*=\\s*[\"']?password|pin\\s*bancar|cod(?:ul)?\\s*pin|seed\\s*phrase|fraza\\s+de\\s+recuperare", I);
    private static final Pattern PAY_FIRMS = Pattern.compile("(?:^|\\.)(?:netopia-payments\\.com|mobilpay\\.ro|euplatesc\\.ro|payu\\.(?:ro|com)|paypal\\.com|stripe\\.com|adyen\\.com|btrl\\.ro|librapay\\.ro|plationline\\.ro|worldpay\\.com|checkout\\.com|shopify\\.com|braintreegateway\\.com|klarna\\.com)$");
    /** The first letters of a program, an archive or a disk image, written as base64. */
    private static final Pattern PACKED_FILE = Pattern.compile("[\"'`](?:UEsDB|TV[pqro][QAB]|UmFyIRoH|N3q8rycc|f0VMRg|ZGV4Cg|0M8R4KGx)");

    private static void page(String t, Result r) {
        String low = t.toLowerCase(Locale.ROOT);
        String target = null;
        Matcher m = ACTION.matcher(t);
        while (m.find()) { String a = m.group(1); if (a.toLowerCase(Locale.ROOT).startsWith("http")) { if (target == null) target = a; link(a, r); } }
        m = REFRESH.matcher(t);
        while (m.find()) link(m.group(1), r);

        boolean asks = FIELD.matcher(t).find();
        boolean card = asks && CARD_NUMBER.matcher(t).find() && CARD_CODE.matcher(t).find();
        boolean secret = asks && SECRET.matcher(t).find();
        if (card || secret) {
            m = TITLE.matcher(t);
            String brand = LinkAnalyzer.brandNamed(m.find() ? m.group(1) : "");
            String host = target == null ? null : LinkAnalyzer.hostOf(target);
            boolean sendsByBot = low.contains("api.telegram.org") || low.contains("discord.com/api/webhooks");
            if (sendsByBot) r.suspect(70, "Pagina cere date secrete și le trimite într-un chat (Telegram sau Discord): așa lucrează hoții de date.");
            else if (brand != null && host != null && !LinkAnalyzer.belongsTo(host, brand) && !PAY_FIRMS.matcher(host).find())
                r.suspect(60, "Pagina folosește numele „" + brand + "”, dar trimite " + (card ? "datele cardului" : "parola") + " la " + host + ". Nu completa nimic.");
            else if (card && secret && (host == null || !PAY_FIRMS.matcher(host).find()))
                r.suspect(35, "Pagină HTML salvată care cere și parola, și datele cardului. Paginile adevărate se deschid în browser, nu dintr-un fișier primit.");
            else if (card) r.note(20, "Pagină salvată care cere datele cardului. Nu completa nimic într-o pagină deschisă dintr-un fișier: intră direct pe site-ul firmei.");
        }
        smuggled(t, low, r);
    }

    private static void smuggled(String t, String low, Result r) {
        boolean builds = low.contains("new blob") || low.contains("mssaveblob") || low.contains("new file(") || low.contains("data:application/octet-stream");
        if (!builds || !low.contains("atob(") && !low.contains("frombase64") && !low.contains("uint8array")) return;
        Matcher m = Pattern.compile("\\.download\\s*=\\s*[\"']([^\"']{1,200})[\"']").matcher(t);
        String file = m.find() ? m.group(1) : null;
        boolean program = file != null && file.matches("(?i).*\\.(?:zip|rar|7z|iso|img|exe|msi|js|vbs|hta|lnk|apk|jar|scr|bat|cmd|ps1|docm|xlsm)");
        if (program || PACKED_FILE.matcher(t).find())
            r.suspect(55, "Pagina conține un fișier ascuns" + (program ? " („" + file + "”)" : "") + " pe care îl „descarcă” singură când o deschizi, ca să treacă de filtrele de e-mail. Nu deschide fișierul apărut.");
        if (!r.findings.isEmpty() && r.findings.get(r.findings.size() - 1).points == 55) r.like("Kira_HTML_Smuggling");
    }

    private static void svg(String t, Result r) {
        String low = t.toLowerCase(Locale.ROOT);
        boolean script = low.contains("<script") || Pattern.compile("\\bon(?:load|click|mouseover|begin)\\s*=\\s*[\"']").matcher(low).find();
        Matcher href = Pattern.compile("(?:xlink:)?href\\s*=\\s*[\"'](https?:[^\"']+)", I).matcher(t);
        while (href.find()) if (!href.group(1).contains("www.w3.org")) link(href.group(1), r);
        if (!script) return;
        if (Pattern.compile("(?:window\\.|document\\.|top\\.)?location(?:\\.href|\\.replace|\\.assign)?\\s*[=(]|atob\\(|fromcharcode|eval\\(|window\\.open|fetch\\(").matcher(low).find()) {
            r.suspect(50, "Imagine SVG cu un script care te trimite pe altă pagină sau ascunde cod. O imagine nu are nevoie de așa ceva: nu o deschide în browser.");
            links(t.replaceAll("https?://www\\.w3\\.org/\\S*", ""), r);
        } else r.note(10, "Imagine SVG care conține un script. Deschisă în browser, poate face mai mult decât să arate o poză.");
    }

    // -------- scripts

    private static final Pattern PIPE = Pattern.compile("\\b(?:curl|wget)\\b[^\\n|;]{0,400}\\|\\s*(?:sudo\\s+)?(?:/bin/)?(?:ba|z|da|k)?sh\\b|\\b(?:ba|z)?sh\\s+-c\\s+[\"']?\\$\\(\\s*(?:curl|wget)|\\b(?:ba|z)?sh\\s+<\\(\\s*(?:curl|wget)", I);
    private static final Pattern PLAIN_HTTP = Pattern.compile("\\bhttp://|://\\d{1,3}(?:\\.\\d{1,3}){3}", I);

    private static void shell(String t, Result r) {
        Matcher m = PIPE.matcher(t);
        boolean bad = false, any = false;
        while (m.find()) {
            any = true;
            bad |= PLAIN_HTTP.matcher(m.group()).find();
            links(m.group(), r);
        }
        if (bad) r.suspect(45, "Script care descarcă un program printr-o conexiune neprotejată și îl pornește imediat, fără să-l vezi. Nu îl rula.");
        else if (any) r.note(15, "Script care descarcă un program de pe internet și îl pornește imediat. Rulează-l doar dacă ai încredere în site-ul din el.");
    }

    private static final Pattern PS_FETCH = Pattern.compile("downloadstring|downloadfile|downloaddata|invoke-webrequest|\\biwr\\b|start-bitstransfer|net\\.webclient|invoke-restmethod|\\birm\\b", I);
    private static final Pattern PS_RUN = Pattern.compile("\\biex\\b|invoke-expression|frombase64string|\\[reflection\\.assembly\\]|virtualalloc", I);
    private static final Pattern PS_HIDDEN = Pattern.compile("powershell[^\\n]{0,200}(?:-e(?:nc|ncodedcommand|c)?\\s+[A-Za-z0-9+/=]{4}|-w(?:indowstyle)?\\s+hidden|downloadstring|\\biex\\b)", I);
    private static final Pattern WIN_FETCH = Pattern.compile("certutil[^\\n]{0,80}-urlcache|bitsadmin[^\\n]{0,80}/transfer|mshta(?:\\.exe)?\\s+[\"']?https?:|regsvr32[^\\n]{0,80}/i:http|\\bcurl\\b[^\\n]{0,300}(?:&&|&|;)\\s*start\\b", I);
    private static final Pattern WSH = Pattern.compile("wscript\\.shell|shell\\.application|adodb\\.stream|scripting\\.filesystemobject", I);
    private static final Pattern WSH_BAD = Pattern.compile("powershell|cmd(?:\\.exe)?\\s*/c|xmlhttp|adodb\\.stream|mshta|\\bhttps?://|chr\\(\\d+\\)\\s*&\\s*chr", I);

    private static void windowsScript(String t, String ext, Result r) {
        boolean ps = ext.startsWith("ps");
        boolean hides = PS_HIDDEN.matcher(t).find() || WIN_FETCH.matcher(t).find();
        boolean fetches = ps && PS_FETCH.matcher(t).find() && PS_RUN.matcher(t).find();
        boolean wsh = !ps && WSH.matcher(t).find() && WSH_BAD.matcher(t).find();
        if (hides || fetches || wsh)
            r.suspect(50, "Script pentru Windows care pornește comenzi ascunse sau descarcă și rulează programe. Pe telefon nu face nimic, dar nu îl deschide pe calculator.");
        else if (ps && PS_FETCH.matcher(t).find() && t.toLowerCase(Locale.ROOT).contains("start-process"))
            r.note(15, "Script pentru Windows care descarcă și instalează un program. Rulează-l doar dacă ai încredere în cine l-a făcut.");
        else if (ext.equals("vbe") || ext.equals("jse")) r.note(20, "Script Windows cu textul ascuns (codat): Kira nu poate citi ce face. Nu îl deschide pe calculator.");
    }

    private static final Pattern LNK_RUNS = Pattern.compile("powershell|cmd(?:\\.exe)?.{0,300}/c|mshta|wscript|cscript|rundll32.{0,200}(?:http|javascript)|regsvr32|certutil|\\bcurl\\b|bitsadmin", I);

    private static void windowsLink(String t, Result r) {
        if (LNK_RUNS.matcher(t).find())
            r.suspect(50, "Scurtătură Windows care nu deschide un document, ci pornește comenzi. Este un mod des folosit de a infecta calculatoare: șterge-o.");
        r.like("Kira_LNK_Hidden_Command");
        links(t, r);
    }
}
