package com.kira.mobile;

import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 3.0.0: what a QR code asks the phone to do, in plain words. Codes are more than links: some connect a stranger's computer to your
 * WhatsApp, some pay, some call. Pure Java; it only explains, it never does what the code asks.
 */
final class QrContent {
    private QrContent() {}

    /** @return a result for the parts that are not web links, or null when there is nothing to say besides checking the links */
    static Verdict explain(String text) {
        String t = text.trim(), low = t.toLowerCase(Locale.ROOT);
        Verdict v = new Verdict();
        v.kind = "qr"; v.target = shown(t); v.detail = "Cod QR";
        if (t.matches("(?s)[0-9]@[A-Za-z0-9+/=,_-]{40,}.*")) return bad(v, 80, "Cod de conectare la WhatsApp", "Cu acest cod, cineva își leagă calculatorul la contul tău de WhatsApp și îți citește mesajele. "
            + "E bun doar dacă l-ai deschis chiar tu, acum, pe web.whatsapp.com sau în aplicația WhatsApp de pe calculatorul tău. Primit prin mesaj sau pe hârtie = înșelătorie.");
        if (low.startsWith("tg://login") || low.startsWith("sgnl://linkdevice") || low.startsWith("https://signal.link/linkdevice") || low.startsWith("https://discord.com/ra/") || low.startsWith("https://s.team/q/"))
            return bad(v, 80, "Cod de conectare la contul tău", "Codul leagă un alt dispozitiv la contul tău de " + (low.startsWith("tg:") ? "Telegram" : low.contains("signal") || low.startsWith("sgnl") ? "Signal" : low.contains("discord") ? "Discord" : "Steam")
                + ". Scanează-l doar dacă l-ai deschis chiar tu, acum, pe dispozitivul tău. Dacă ți l-a trimis cineva, îți ia contul.");
        if (low.startsWith("fido:/")) return watch(v, 30, "Cod pentru intrare cu cheie de acces (passkey)", "Codul te conectează la un cont de pe alt dispozitiv. Folosește-l doar dacă tu ai pornit conectarea.");
        if (low.startsWith("otpauth")) return bad(v, 60, "Cheie secretă pentru coduri în doi pași", "Cine are acest cod QR îți poate genera codurile de conectare. Nu trimite nimănui poza lui. Dacă ți l-a dat altcineva, nu-l adăuga la contul tău.");
        if (low.startsWith("wc:")) return bad(v, 60, "Conectare la un portofel crypto", "Codul leagă portofelul tău crypto de un site. Un site fals îți poate cere apoi să semnezi o tranzacție care îl golește.");
        if (low.matches("(?s)(bitcoin|ethereum|litecoin|tron|solana|monero|dogecoin|ripple|lightning):.*")) return watch(v, 35, "Cere o plată în crypto", "O plată crypto nu se poate întoarce. Verifică adresa cu destinatarul, pe altă cale. Autocolante cu coduri false se lipesc des peste cele bune.");
        if (t.startsWith("BCD\n") || t.startsWith("BCD\r\n")) {
            String[] l = t.split("\r?\n", -1);
            return watch(v, 25, "Cere un transfer bancar", "Către: " + at(l, 5) + ", IBAN " + at(l, 6) + (at(l, 7).equals("?") ? "" : ", suma " + at(l, 7)) + ". Compară numele și IBAN-ul cu cele de pe factură sau din contract înainte să plătești.");
        }
        if (low.startsWith("sms:") || low.startsWith("smsto:")) return watch(v, 30, "Trimite un SMS", "Codul pregătește un SMS către " + number(t) + ". Numerele scurte pot costa mult sau pot porni un abonament.");
        if (low.startsWith("tel:")) {
            if (low.matches("tel:(?:\\*|#|%2a|%23).*")) return bad(v, 70, "Formează un cod de telefon ascuns", "Codul formează „" + number(t) + "”. Codurile cu * și # pot redirecționa apelurile tale către alt număr.");
            return watch(v, 25, "Sună la un număr", "Codul sună la " + number(t) + ". Pentru bancă sau o instituție, folosește numărul de pe card ori de pe site-ul oficial, nu pe acesta.");
        }
        if (low.startsWith("wifi:")) {
            String name = part(t, "S"), type = part(t, "T");
            boolean open = type == null || type.isEmpty() || "nopass".equalsIgnoreCase(type);
            return open ? watch(v, 20, "Conectează la o rețea Wi-Fi fără parolă", "Rețeaua „" + name + "” e deschisă: cine o administrează vede ce site-uri deschizi. Nu intra pe ea la bancă.")
                : fine(v, "Conectează la o rețea Wi-Fi", "Rețeaua „" + name + "”. Conectează-te doar dacă știi a cui este.");
        }
        if (low.startsWith("lpa:")) return watch(v, 25, "Instalează un eSIM", "Codul adaugă un abonament de telefon. Folosește-l doar dacă l-ai cerut de la operatorul tău și nu-l arăta altcuiva: merge o singură dată.");
        if (low.startsWith("intent:") || low.startsWith("android-app:")) return bad(v, 50, "Deschide direct o aplicație din telefon", "Codul pornește o aplicație cu date alese de altcineva. Codurile obișnuite, din magazine sau restaurante, nu fac asta.");
        if (low.startsWith("market:")) return watch(v, 20, "Deschide o aplicație în magazin", "Verifică numele și firma aplicației înainte să o instalezi.");
        if (low.startsWith("javascript:") || low.startsWith("data:")) return bad(v, 70, "Conține cod ascuns", "Codul QR conține direct cod sau o pagină, nu o adresă. Nu-l deschide.");
        if (low.startsWith("begin:vcard") || low.startsWith("mecard:")) return fine(v, "Carte de vizită", "Adaugă un contact. Un nume din contacte nu dovedește cine e persoana.");
        if (low.startsWith("begin:vevent") || low.startsWith("begin:vcalendar")) return fine(v, "Eveniment pentru calendar", "Adaugă un eveniment. Linkurile din el, dacă există, sunt verificate mai jos.");
        if (low.startsWith("geo:")) return fine(v, "Loc pe hartă", "Deschide un loc pe hartă.");
        if (low.startsWith("mailto:") || low.startsWith("matmsg:")) return fine(v, "Pregătește un e-mail", "Codul pregătește un e-mail. Citește-l înainte să-l trimiți.");
        return null;
    }

    /** Text, shown as it is, for a code without any link. */
    static Verdict plainText(String text) {
        Verdict v = new Verdict();
        v.kind = "qr"; v.target = shown(text.trim()); v.detail = "Cod QR";
        return fine(v, "Doar text, fără link", "Codul conține numai textul de mai jos.");
    }

    private static Verdict bad(Verdict v, int pts, String head, String why) { v.add(Verdict.Level.SUSPICIOUS, pts, why); v.headline = head; return v; }
    private static Verdict watch(Verdict v, int pts, String head, String why) { v.add(Verdict.Level.INFO, pts, why); v.headline = head; return v; }
    private static Verdict fine(Verdict v, String head, String why) { v.reasons.add(why); v.headline = head; return v; }

    private static String at(String[] l, int i) { return i < l.length && !l[i].trim().isEmpty() ? l[i].trim() : "?"; }

    private static String number(String t) {
        String n = t.substring(t.indexOf(':') + 1).replaceAll("[?:;].*$", "").replace("%23", "#").replace("%2a", "*").replace("%2A", "*").trim();
        return n.isEmpty() ? "un număr" : n;
    }

    /** One field of "WIFI:T:WPA;S:name;P:pass;;". */
    private static String part(String t, String key) {
        Matcher m = Pattern.compile("(?:^WIFI:|;)" + key + ":((?:\\\\.|[^;\\\\])*)", Pattern.CASE_INSENSITIVE).matcher(t);
        return m.find() ? m.group(1).replaceAll("\\\\(.)", "$1") : null;
    }

    /** The Wi-Fi password and secret keys are not repeated on the screen. */
    private static String shown(String t) {
        String s = t.replaceAll("(?i)(;P:)(?:\\\\.|[^;\\\\])*", "$1•••").replaceAll("(?i)(secret=)[^&]*", "$1•••");
        return s.length() > 300 ? s.substring(0, 299) + "…" : s;
    }

    /** The worst result first: the user reads the top one. */
    static void sort(List<Verdict> l) { java.util.Collections.sort(l, (a, b) -> b.level.ordinal() != a.level.ordinal() && a.level != Verdict.Level.ERROR && b.level != Verdict.Level.ERROR ? b.level.ordinal() - a.level.ordinal() : b.riskScore - a.riskScore); }
}
