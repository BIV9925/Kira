package com.kira.mobile;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Offline tests for the link, message, score and file-reading engines (no Android, no internet, no libraries).
 * Run: bash tools/tests/run-tests.sh
 * Each test is either a known attack that must be caught, or a legitimate case that must NOT be flagged
 * (false positives matter as much as missed attacks).
 */
public final class KiraTests {
    private static int passed, failed;
    private static final List<String> failures = new ArrayList<String>();
    private static LinkAnalyzer la;

    public static void main(String[] args) throws Exception {
        File assets = new File(args.length > 0 ? args[0] : "app/src/main/assets");
        la = new LinkAnalyzer(assets);

        urlRegressions();
        urlRedirects();
        shortLinks();
        messages();
        scoring();
        fileReading(assets);

        System.out.println();
        System.out.println(passed + " teste trecute, " + failed + " picate.");
        for (String f : failures) System.out.println("  PICAT: " + f);
        System.exit(failed == 0 ? 0 : 1);
    }

    // ------------------------------------------------------------------ URL: what already worked must keep working

    static void urlRegressions() {
        threat("https://paypal-secure-login.com/verify", "domeniu fals cu numele PayPal");
        threat("https://paypal.com.account-verify.xyz/login", "subdomeniu înșelător");
        threat("https://p\u0430ypal.com/", "litere chirilice (homograf)");
        threat("https://www.paypal.com@evil.example/", "truc cu @");
        notThreat("https://www.paypal.com/signin", "PayPal oficial");
        notThreat("https://www.bancatransilvania.ro/", "BT oficial");
        notThreat("https://github.com/BIV9925/Kira", "GitHub");
        notThreat("https://www.emag.ro/telefoane/c", "eMAG oficial");
        Verdict doc = la.analyze("http://192.0.2.10/login", false);
        check(doc.level != Verdict.Level.CLEAN, "IP de documentație semnalat");
        Verdict http = la.analyze("http://example.org/", false);
        check(!http.isThreat() && "http".equals(http.tier), "http simplu: doar avertisment, nu pericol");
    }

    // ------------------------------------------------------------------ URL: redirects, encodings, fragments, nesting

    static void urlRedirects() {
        Verdict g = la.analyze("https://www.google.com/url?q=https://paypal-verify-account.xyz/login", false);
        check(g.isThreat(), "redirect prin google.com/url către phishing");
        check(g.redirectTo != null && g.redirectTo.contains("paypal-verify-account.xyz"), "destinația finală afișată (google)");
        check(hasReason(g, "destinația finală: paypal-verify-account.xyz"), "domeniu inițial vs final (google)");

        Verdict dbl = la.analyze("https://example.com/r?u=https%253A%252F%252Fpaypal-login.top%252Fverify", false);
        check(dbl.isThreat(), "parametru codat de două ori către phishing");

        Verdict triple = la.analyze("https://example.com/r?u=https%25253A%25252F%25252Fpaypal-login.top%25252Fverify", false);
        check(triple.isThreat(), "parametru codat de trei ori către phishing");

        Verdict frag = la.analyze("https://example.com/#https://paypal-secure.xyz/login", false);
        check(frag.isThreat(), "destinație ascunsă după #");
        check(hasReason(frag, "după „#”"), "explică trucul cu #");

        Verdict frag2 = la.analyze("https://app.example.net/#/login?redirect=https%3A%2F%2Frevolut-verify.top%2Fsignin", false);
        check(frag2.isThreat(), "redirect în parametru după #/login?redirect=");

        Verdict b64 = la.analyze("https://track.example.com/c?url=aHR0cHM6Ly9wYXlwYWwtbG9naW4udG9wL3ZlcmlmeQ==", false);
        check(b64.isThreat(), "destinație codată base64");
        check(hasReason(b64, "base64"), "explică base64");

        Verdict nested = la.analyze("https://a.example.com/?u=https://b.example.org/?next=https://paypal-login.top/verify", false);
        check(nested.isThreat(), "destinații imbricate (link în link în link)");
        check(nested.redirectTo != null && nested.redirectTo.contains("paypal-login.top"), "destinația cea mai adâncă este cea afișată");

        Verdict path = la.analyze("https://out.example.com/go/https://paypal-login.top/verify", false);
        check(path.isThreat(), "destinație lipită în cale");

        Verdict open = la.analyze("https://www.google.com/url?q=https://some-unknown-blog.example/", false);
        check(open.level == Verdict.Level.INFO && open.riskScore >= 20 && open.riskScore < 40, "site oficial folosit ca trambulină: atenție, nu suspect");

        Verdict official = la.analyze("https://accounts.google.com/signin?continue=https://mail.google.com/mail/", false);
        check(!official.isThreat() && official.riskScore < 20, "redirect oficial către site oficial: fără alarmă");

        Verdict plainFrag = la.analyze("https://ro.wikipedia.org/wiki/Romania#Istorie", false);
        check(!plainFrag.isThreat() && plainFrag.riskScore < 20, "fragment normal (#Istorie) nu este semnalat");
    }

    // ------------------------------------------------------------------ "Află destinația"

    static void shortLinks() {
        Verdict s = la.analyze("https://bit.ly/3abcXYZ", false);
        check(s.shortened && !s.isThreat(), "link scurtat recunoscut, fără verdict de pericol");

        LinkAnalyzer.Resolution none = new LinkAnalyzer.Resolution();
        none.hops.add("https://bit.ly/3abcXYZ");
        none.finalUrl = "https://bit.ly/3abcXYZ";
        none.problem = "Serviciul bit.ly nu a dat nicio destinație (răspuns HTTP 404).";
        Verdict n = la.analyzeResolution("https://bit.ly/3abcXYZ", none, false);
        check(hasReason(n, "nu a dat nicio destinație") && hasReason(n, "necunoscută"), "fără destinație: spune clar, nu repetă analiza");
        check(!n.shortened, "fără buton „Află destinația” repetat");

        LinkAnalyzer.Resolution chain = new LinkAnalyzer.Resolution();
        chain.hops.add("https://bit.ly/3abc");
        chain.hops.add("https://tinyurl.com/xyz");
        chain.hops.add("https://paypal-login.top/verify");
        chain.finalUrl = "https://paypal-login.top/verify";
        Verdict c = la.analyzeResolution("https://bit.ly/3abc", chain, false);
        check(c.isThreat(), "lanț scurtat către phishing: pericol");
        check(hasReason(c, "bit.ly  →  tinyurl.com  →  paypal-login.top"), "afișează lanțul complet");
        check(hasReason(c, "Domeniul inițial: bit.ly") && hasReason(c, "domeniul final: paypal-login.top"), "domeniu inițial și final");

        LinkAnalyzer.Resolution ok = new LinkAnalyzer.Resolution();
        ok.hops.add("https://bit.ly/gh");
        ok.hops.add("https://github.com/BIV9925/Kira");
        ok.finalUrl = "https://github.com/BIV9925/Kira";
        check(!la.analyzeResolution("https://bit.ly/gh", ok, false).isThreat(), "lanț scurtat către site legitim: fără alarmă");

        check("https://example.com/x".equals(LinkAnalyzer.findHtmlRedirect("<html><meta http-equiv=\"refresh\" content=\"0;URL=https://example.com/x\"></html>")), "HTML: meta refresh");
        check("https://example.com/y".equals(LinkAnalyzer.findHtmlRedirect("<script>window.location.replace(\"https://example.com/y\")</script>")), "HTML: location.replace");
        check("https://example.com/z?a=1&b=2".equals(LinkAnalyzer.findHtmlRedirect("<meta content='0; url=https://example.com/z?a=1&amp;b=2' http-equiv='refresh'>")), "HTML: meta refresh inversat + &amp;");
        check(LinkAnalyzer.findHtmlRedirect("<html><body>Hello</body></html>") == null, "HTML fără redirect");
    }

    // ------------------------------------------------------------------ messages

    static void messages() {
        // legitimate messages that used to look like scams
        notScam("Codul tău de autentificare BT Pay este 482913. Nu divulga nimănui acest cod. Banca nu îți va cere niciodată codul.", 0, "SMS real cu cod OTP + avertisment");
        notScam("ING: Codul de confirmare pentru plata de 120,50 RON la EMAG este 739102. Nu comunicați acest cod nimănui.", 0, "SMS real ING 3D Secure");
        notScam("Tranzacție card ****1234: 150 RON la Kaufland. Dacă nu recunoști tranzacția, sună la numărul de pe spatele cardului.", 0, "notificare tranzacție card");
        notScam("Livrarea comenzii tale eMAG este programată mâine între 10 și 14. Curierul te va suna înainte.", 0, "notificare livrare legitimă");
        notScam("Revolut: Nu vă vom cere niciodată codul PIN, parola sau codurile din SMS. Nu le comunicați nimănui, nici angajaților noștri.", 0, "avertisment de securitate al băncii");
        notScam("Codul tău WhatsApp: 123-456. Nu trimite acest cod nimănui.", 0, "SMS real WhatsApp cu cod");
        notScam("Telegram code: 54821. Do not give this code to anyone, even if they say they are from Telegram!", 0, "SMS real Telegram (engleză)");
        notScam("BCR: Cardul tău a fost blocat temporar după 3 introduceri greșite ale PIN-ului. Îl poți debloca din aplicația George.", 0, "card blocat după PIN greșit: cel mult atenție", true);
        notScam("Urgent: ședința de mâine se mută la ora 10, te rog anunță și echipa.", 0, "mesaj urgent, dar normal");
        Verdict legit = la.analyzeMessage("Codul tău de autentificare BT Pay este 482913. Nu divulga nimănui acest cod.", 0);
        check(legit != null && legit.level == Verdict.Level.CLEAN && hasReason(legit, "avertisment corect"), "explică de ce SMS-ul real e în regulă");

        // scams
        scam("Salut! Ți-am trimis din greșeală un cod de 6 cifre prin SMS, poți să mi-l trimiți te rog? E urgent", 0, 70, "furt cont WhatsApp: cod „din greșeală”");
        scam("Bună, te rog votează-mă la concurs! Îți vine un cod pe SMS, trimite-mi-l și gata", 0, 70, "furt cont prin „vot”");
        scam("Hey, mi-a venit codul de verificare WhatsApp pe numărul tău, mi-l poți da?", 0, 70, "cod WhatsApp cerut");
        scam("Ca să primești coletul, formează **21*0722111222# și apasă apel.", 0, 70, "redirecționare apeluri **21*");
        scam("Nu spune nimănui, dar trimite-mi codul primit acum pe SMS.", 0, 70, "negație folosită ca acoperire");
        scam("FAN Courier: coletul dvs. este reținut. Achitați taxa de 2,99 lei aici: https://fan-colet.top/plata", 1, 40, "colet reținut + taxă + link");
        scam("Contul dvs. ING a fost suspendat. Confirmați datele aici urgent: https://ing-verificare.xyz", 1, 40, "cont suspendat + confirmare date + link");
        scam("Mama, am număr nou, telefonul mi s-a stricat. Am nevoie urgent de bani, îți explic mai târziu.", 0, 40, "rudă cu număr nou cere bani");
        scam("Am nevoie de codul de 6 cifre care ți-a venit acum, e pentru contul meu de WhatsApp.", 0, 70, "cere codul de 6 cifre");
        scam("Pentru a evita blocarea contului, răspundeți cu codul primit prin SMS în 10 minute.", 0, 60, "răspunde cu codul");
        scam("Introduceți datele cardului și codul CVV pentru a primi rambursarea.", 0, 60, "cere date de card și CVV");
        scam("Felicitări, ați câștigat un iPhone! Plătiți doar taxa de livrare de 9 lei: https://premiu-iphone.top", 1, 40, "premiu fals + taxă + link");
    }

    // ------------------------------------------------------------------ score

    static void scoring() {
        Verdict v = new Verdict();
        v.combinedScore = true;
        v.add(Verdict.Level.INFO, 25, "a"); v.add(Verdict.Level.INFO, 15, "b"); v.add(Verdict.Level.INFO, 10, "c");
        check(v.riskScore < 50, "semnele slabe nu se adună până la „suspect” (" + v.riskScore + ")");
        Verdict w = new Verdict();
        w.combinedScore = true;
        w.add(Verdict.Level.SUSPICIOUS, 70, "a"); w.add(Verdict.Level.SUSPICIOUS, 60, "b");
        check(w.riskScore >= 85 && w.riskScore < 100, "două semne puternice: risc ridicat, dar nu 100 fără confirmare (" + w.riskScore + ")");
        Verdict old = new Verdict();
        old.add(Verdict.Level.INFO, 40, "a"); old.add(Verdict.Level.INFO, 30, "b");
        check(old.riskScore == 70, "aplicațiile și fișierele păstrează scorul vechi");
        check("risc scăzut".equals(Verdict.band(10)) && "atenție".equals(Verdict.band(25)) && "suspect".equals(Verdict.band(55))
            && "risc ridicat".equals(Verdict.band(75)) && "periculos".equals(Verdict.band(95)), "treptele 0-19/20-39/40-69/70-89/90-100");
        Verdict one = la.analyze("https://cheap-site.shop/", false);
        check(!one.isThreat(), "doar extensie ieftină (.shop): nu e verdict negativ");
        check(la.analyze("https://example.com/", false).reasons.get(0).contains("nu garantează"), "„nu am găsit semne” nu înseamnă „sigur”");
    }

    // ------------------------------------------------------------------ files: EICAR read through a provider that fails at the end

    static final String EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    static void fileReading(File assets) throws Exception {
        check(EICAR.length() == 68, "șirul EICAR are 68 de caractere");
        ContentRules rules;
        try (InputStream in = new java.io.FileInputStream(new File(assets, "rules/kira_rules.txt"))) { rules = new ContentRules(in); }

        // 1) the whole file arrives, then the provider throws on the last read and on close (what the phone showed)
        TolerantInputStream t = new TolerantInputStream(new FailingStream(EICAR.getBytes(StandardCharsets.ISO_8859_1), true, true));
        ContentRules.Matcher m = rules.newMatcher();
        StreamFeeder.feed(m, t, 8L * 1024 * 1024);
        t.close();
        check(t.count() == 68, "toate cele 68 de octeți au fost păstrate");
        check(t.error() != null, "eroarea furnizorului e reținută (pentru mesaj)");
        check(hasRule(m, "EICAR_TEST"), "EICAR detectat deși furnizorul aruncă IOException la final");

        // 2) nothing arrives: the error must still be thrown so the scanner can try the second way to open the file
        boolean thrown = false;
        try { new TolerantInputStream(new FailingStream(new byte[0], true, false)).read(new byte[10], 0, 10); }
        catch (IOException e) { thrown = true; }
        check(thrown, "fără date: eroarea ajunge la scanner (încearcă altă metodă)");

        // 3) normal file
        TolerantInputStream ok = new TolerantInputStream(new ByteArrayInputStream((EICAR + "\r\n").getBytes(StandardCharsets.ISO_8859_1)));
        ContentRules.Matcher m2 = rules.newMatcher();
        StreamFeeder.feed(m2, ok, 8L * 1024 * 1024);
        check(ok.error() == null && hasRule(m2, "EICAR_TEST"), "EICAR detectat în fișier normal (cu rând nou la final)");

        check(TolerantInputStream.describe(new IOException("Remote error: Transport endpoint\nis not connected")).equals("IOException: Remote error: Transport endpoint is not connected"),
            "mesajul de eroare e scurt și pe un rând");
    }

    /** Gives its bytes, then throws (like a pipe closed with an error by the app that offers the file). */
    static final class FailingStream extends InputStream {
        private final byte[] data; private int pos; private final boolean failAtEnd, failOnClose;
        FailingStream(byte[] d, boolean failAtEnd, boolean failOnClose) { data = d; this.failAtEnd = failAtEnd; this.failOnClose = failOnClose; }
        @Override public int read() throws IOException { byte[] b = new byte[1]; int n = read(b, 0, 1); return n < 0 ? -1 : b[0] & 255; }
        @Override public int read(byte[] b, int off, int len) throws IOException {
            if (pos >= data.length) { if (failAtEnd) throw new IOException("Remote error: provider closed with error"); return -1; }
            int n = Math.min(len, data.length - pos);
            System.arraycopy(data, pos, b, off, n); pos += n; return n;
        }
        @Override public void close() throws IOException { if (failOnClose) throw new IOException("Remote error"); }
    }

    // ------------------------------------------------------------------ helpers

    static boolean hasRule(ContentRules.Matcher m, String id) { for (ContentRules.Rule r : m.matches()) if (id.equals(r.id)) return true; return false; }

    static void threat(String url, String what) {
        Verdict v = la.analyze(url, false);
        check(v.isThreat(), what + " → " + url + " (primit: " + v.levelText() + " " + v.riskScore + ")");
    }

    static void notThreat(String url, String what) {
        Verdict v = la.analyze(url, false);
        check(!v.isThreat() && v.riskScore < 20, what + " nu e semnalat → " + url + " (primit: " + v.levelText() + " " + v.riskScore + " " + v.reasons + ")");
    }

    static void scam(String text, int links, int minScore, String what) {
        Verdict v = la.analyzeMessage(text, links);
        check(v != null && v.level == Verdict.Level.SUSPICIOUS && v.riskScore >= minScore,
            "țeapă detectată: " + what + " (primit: " + (v == null ? "nimic" : v.levelText() + " " + v.riskScore + " " + v.reasons) + ")");
    }

    static void notScam(String text, int links, String what) { notScam(text, links, what, false); }

    /** allowAttention: an "Atenție" (never "Suspect") is acceptable for messages that do carry one real sign. */
    static void notScam(String text, int links, String what, boolean allowAttention) {
        Verdict v = la.analyzeMessage(text, links);
        check(v == null || (v.level != Verdict.Level.SUSPICIOUS && v.riskScore < (allowAttention ? 40 : 20)),
            "fără alarmă falsă: " + what + " (primit: " + (v == null ? "nimic" : v.levelText() + " " + v.riskScore + " " + v.reasons) + ")");
    }

    static boolean hasReason(Verdict v, String part) { for (String r : v.reasons) if (r.contains(part)) return true; return false; }

    static void check(boolean ok, String name) {
        if (ok) { passed++; System.out.println("  ok  " + name); }
        else { failed++; failures.add(name); System.out.println("  XX  " + name); }
    }
}
