package com.kira.mobile;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * 3.0.0: what the words found in an app's code mean together with what the app is and can reach. Until 2.9.0 one word was sometimes
 * enough for "Suspect": Xiaomi's Gallery was called a miner because of five letters. Now an alarm needs two independent signs; one alone
 * is only told, never counted as a threat. Pure Java (no Android classes), tested offline; {@link AppScanner} collects the facts.
 */
final class AppRules {
    private AppRules() {}

    static final class Facts {
        /** Put on the phone by its maker. */
        boolean preinstalled;
        /** No icon in the menu. */
        boolean hidden;
        /** Says in its name that it mines. */
        boolean declaredMiner;
        boolean accessibility, notifications, sms, contacts, calls, mic, camera, location, storage;
        /** A file named like a mining program / a mining library is inside. */
        boolean minerFile, minerLibrary;
        /** Encrypted file inside or code that is missing. */
        boolean hiddenCode;
    }

    /** One rule that matched. evidence = „word” în file, or "". */
    static final class Hit {
        final String id, severity, text, evidence;
        final boolean yara;
        Hit(String id, String severity, String text, String evidence, boolean yara) {
            this.id = id; this.severity = severity; this.text = text; this.evidence = evidence == null ? "" : evidence; this.yara = yara;
        }
    }

    static final class Line {
        final Verdict.Level level; final int points; final String text;
        Line(Verdict.Level l, int p, String t) { level = l; points = p; text = t; }
    }

    static final class Result {
        final List<Line> lines = new ArrayList<Line>();
        String category;
        /** Weak signs: descriptions (counted together with the app's access) and the ones only worth a note in the report. */
        final List<String> info = new ArrayList<String>(), notes = new ArrayList<String>();
        /** Different kinds of risky code; the rules that only repeat "uses Accessibility / windows" are not counted. */
        final Set<String> risky = new HashSet<String>();
        /** All kinds of weak signs, the ones above included. */
        final Set<String> topics = new HashSet<String>();

        /** Risky code that says something together with Accessibility and overlay windows. */
        boolean codeSign() { return risky.size() >= 2 || risky.contains("dynamic") || risky.contains("sms"); }

        /**
         * 3.0.4: signed with the key its maker publishes. Weak signs (Instagram loads parts of its own code from memory) stay in the report
         * as notes, as for apps from a store; the serious rules in "lines" still count.
         */
        void genuine() { notes.addAll(info); info.clear(); risky.clear(); topics.clear(); }

        private void add(Verdict.Level l, int p, String t) { lines.add(new Line(l, p, t)); }
    }

    /** Commands and calls that administration, root or automation apps also show in their help pages. */
    private static final Set<String> NEEDS_COMPANY = new HashSet<String>(Arrays.asList("ROOT_SELINUX_OFF", "SILENT_ACCESSIBILITY", "SILENT_ADMIN"));

    /** Two rules of the same kind are one sign, not two. */
    private static String topic(String id) {
        if (id.equals("DYNAMIC_CODE") || id.contains("Hidden_Dex")) return "dynamic";
        if (id.startsWith("ROOT_")) return "root";
        if (id.startsWith("SMS_")) return "sms";
        return id;
    }

    static Result judge(List<Hit> hits, Facts f) {
        Result r = new Result();
        Set<String> ids = new HashSet<String>();
        for (Hit h : hits) ids.add(h.id);
        miner(hits, ids, f, r);
        boolean telegram = ids.contains("TELEGRAM_C2"), intercept = ids.contains("SMS_INTERCEPT");
        boolean exploit = ids.contains("ROOT_EXPLOIT_KERNEL"), rootWords = exploit || ids.contains("ROOT_EXPLOIT_CVE");
        int commands = 0;
        for (String id : NEEDS_COMPANY) if (ids.contains(id)) commands++;
        // messages, codes, the screen: enough alone; files, microphone, camera, location only in pairs
        int weakReach = (f.mic ? 1 : 0) + (f.camera ? 1 : 0) + (f.location ? 1 : 0) + (f.storage ? 1 : 0);
        boolean reaches = f.sms || f.notifications || f.accessibility || f.contacts || f.calls || weakReach >= 2;

        for (Hit h : hits) {
            if (h.id.startsWith("MINER") || "hint".equals(h.severity)) continue;
            String seen = h.evidence.isEmpty() ? "" : " Găsit: " + h.evidence + ".";
            boolean malware = "malware".equals(h.severity), suspicious = "suspicious".equals(h.severity);
            if (f.preinstalled) {
                // the maker's own apps legitimately contain many "risky" calls
                boolean strong = h.id.equals("ROOT_EXPLOIT_KERNEL") || h.id.equals("ROOT_PERSIST") || h.yara && malware
                    || telegram && intercept && (h.id.equals("TELEGRAM_C2") || h.id.equals("SMS_INTERCEPT"));
                if (strong) r.add(Verdict.Level.SUSPICIOUS, 50, sentence(h.text) + " Aplicația e preinstalată: verifică cu producătorul." + seen);
                else if (h.id.equals("TELEGRAM_C2") || h.id.equals("SMS_INTERCEPT")) r.notes.add(sentence(h.text) + " Un singur semn, într-o aplicație pusă de producător: nu e un motiv de alarmă." + seen);
                continue;
            }
            if (malware) { r.add(Verdict.Level.MALWARE, 90, sentence(h.text) + seen); continue; }
            if (h.id.equals("TELEGRAM_C2") && !reaches) {
                r.add(Verdict.Level.INFO, 15, "Trimite mesaje printr-un bot Telegram. Nu cere acces la SMS-uri, contacte, notificări sau ecran, deci poate fi doar o aplicație care îți trimite alerte.");
                continue;
            }
            if (NEEDS_COMPANY.contains(h.id) && !(f.hidden || f.sms || f.hiddenCode || rootWords || commands >= 2 || intercept || telegram && reaches)) {
                r.add(Verdict.Level.INFO, 10, sentence(h.text) + " Singur nu dovedește nimic: aplicațiile de administrare, automatizare sau root scriu aceleași comenzi în ajutorul lor." + seen);
                continue;
            }
            if (suspicious) { r.add(Verdict.Level.SUSPICIOUS, 35, sentence(h.text) + seen); continue; }
            r.info.add(h.text);
            String t = topic(h.id);
            r.topics.add(t);
            if (!h.id.equals("ACCESSIBILITY_ABUSE") && !h.id.equals("OVERLAY_INJECT")) r.risky.add(t);
        }
        return r;
    }

    private static void miner(List<Hit> hits, Set<String> ids, Facts f, Result r) {
        boolean code = ids.contains("MINER_XMR".concat("IG")) || ids.contains("MINER_STRATUM");
        // the name of a miner counts only when a file with such a name is inside too
        if (!code && !(ids.contains("MINER_WORD") && (f.minerFile || f.minerLibrary))) return;
        StringBuilder found = new StringBuilder();
        for (Hit h : hits) if (h.id.startsWith("MINER") && !h.evidence.isEmpty() && found.indexOf(h.evidence) < 0 && !(code && h.id.equals("MINER_WORD")))
            found.append(found.length() == 0 ? " Găsit: " : ", ").append(h.evidence);
        String seen = found.length() == 0 ? "" : found + ".";
        String what = f.minerFile ? "conține programul de minat (executabil de minat Monero sau similar)"
            : f.minerLibrary ? "conține o bibliotecă de minat (Monero sau similar)" : "conține cod de minat criptomonede";
        if (f.preinstalled)
            r.add(Verdict.Level.SUSPICIOUS, 50, "Aplicație preinstalată care " + what + ", cu cel puțin două semne diferite. Verifică cu producătorul telefonului." + seen);
        else if (!f.hidden && f.declaredMiner) {
            r.add(Verdict.Level.INFO, 20, "Miner instalat voluntar: aplicația spune deschis că minează criptomonede și " + what + ". Nu e malware, dar consumă procesor, baterie și se încălzește telefonul." + seen);
            r.category = "Miner instalat voluntar (declarat)";
        } else if (f.hidden) {
            r.add(Verdict.Level.MALWARE, 90, "Miner ascuns: " + what + ", iar aplicația nu are iconiță în meniu (se ascunde)." + seen);
            r.category = "Miner ascuns, neautorizat";
        } else {
            r.add(Verdict.Level.SUSPICIOUS, 60, "Miner nedeclarat: " + what + ", deși numele aplicației nu spune că minează. Dacă nu ai instalat-o pentru minat, dezinstaleaz-o." + seen);
            r.category = "Miner nedeclarat";
        }
    }

    private static String sentence(String s) { return s.endsWith(".") || s.endsWith("!") ? s : s + "."; }
}
