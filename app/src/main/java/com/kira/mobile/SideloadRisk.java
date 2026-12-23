package com.kira.mobile;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 2.9.0: what an app from outside the store says it is, compared with what it can reach. A parcel, tax or invitation "app" that reads SMS
 * has no honest reason to: that is how bank codes are stolen today. A backup, a watch or an SMS app has one, so those only get a remark.
 * Pure Java (no Android classes), tested offline; {@link AppScanner} collects the facts.
 */
final class SideloadRisk {
    static final class Facts {
        String label = "";
        /** Id of the app type found by {@link PermissionAudit} from the NAME of the app, or null. */
        String type;
        boolean internet, smsRead, smsSend, contacts, calls, location, mic, camera, overlay, installs, accessibility, notifications, admin;
        /** PROCESS_OUTGOING_CALLS: can see a call before it is made and send it elsewhere. */
        boolean redirectCalls;
        /** Answers card readers like a bank card (HostApduService). */
        boolean cardEmulation;
        boolean keyboard;
        /** Declares everything an SMS app needs, or is the phone's SMS app. */
        boolean smsApp;
        boolean hidden, nestedApk, encryptedPayload;
        /** 3.0.0: has its own VPN service; carries a proxy for the TON network; can let strangers' traffic through the phone. */
        boolean vpn, tonProxy, tunnel;
        /** Signed by the real maker. */
        boolean genuine;
    }

    static final class Finding {
        final boolean suspicious; final int points; final String text;
        Finding(boolean s, int p, String t) { suspicious = s; points = p; text = t; }
    }

    private static final String[][] COSTUMES = {
        {"o aplicație de curierat", "posta|colet\\w*|curier\\w*|courier|parcel\\w*|awb|fan ?courier|sameday|cargus|dhl|dpd|gls|fedex|livrar\\w*|pachet\\w*|delivery"},
        {"o aplicație a statului", "anaf|spv|ghiseul|guvern\\w*|primari\\w*|politi\\w*|police|amend\\w*|amenzi|impozit\\w*|taxe?|cnas|pensi\\w*|ajutor|rovinie\\w*|erovinie\\w*|roeid"},
        {"o invitație", "invita\\w*|nunta|botez|wedding|invite"},
        {"o aplicație de bancă", "banca|bancar\\w*|bank|banking|card\\w*|bt ?pay|bcr|brd|ing|cec|raiffeisen|unicredit|revolut|george"},
        {"o aplicație de împrumuturi", "credit\\w*|imprumut\\w*|loan\\w*|cash|ifn"},
        {"o galerie de poze", "foto|poze|poza|galerie|gallery|photos?|album"},
        {"un player video", "video|player|iptv|tvtap|xxx|18|filme?|movies?|tiktok|youtube|netflix"},
        {"un cititor de documente", "pdf|reader|documente?|factura|facturi|invoice"},
        {"o actualizare", "update\\w*|updater|actualiz\\w*|chrome|flash|browser|play services|google play"},
        {"o aplicație de premii", "premi\\w*|voucher\\w*|bonus|cadou\\w*|castig\\w*|loterie|gift"},
        {"o aplicație de energie sau telefonie", "electrica|hidroelectrica|enel|ppc|eon|engie|digi|orange|vodafone|telekom"},
    };

    /** What the name of the app pretends ("o aplicație de curierat"), or null for a name that promises nothing of the kind. */
    static String costume(String label) {
        StringBuilder b = new StringBuilder(" ");
        for (String w : KnownApps.words(label)) b.append(w).append(' ');
        for (String[] c : COSTUMES) {
            Matcher m = Pattern.compile(" (?:" + c[1] + ") ").matcher(b);
            if (m.find()) return c[0];
        }
        return null;
    }

    /** Ad blockers, firewalls and well-known security apps really have both a VPN and Accessibility. */
    private static final Pattern GUARD = Pattern.compile("\\b(?:ad-? ?(?:guard|block\\w*)|\\w*blocker|blokada|blocare (?:de )?reclame|rethink\\w*|netguard|firewall|malwarebytes|bitdefender|kaspersky|eset|avast|norton)\\b");

    static List<Finding> judge(Facts f) {
        List<Finding> out = new ArrayList<Finding>();
        if (f.genuine) return out;
        // a type whose work is SMS (messenger, watch, automation, backup) explains the access; a costume of the kind above never does
        String costume = "messaging".equals(f.type) || "automation".equals(f.type) || "security".equals(f.type) || "parental".equals(f.type) ? null : costume(f.label);

        if (f.smsRead && !f.smsApp && f.internet && f.hidden)
            out.add(new Finding(true, 55, "Citește SMS-urile și nu are iconiță în meniu, deci nu vrea să fie văzută. Codurile de la bancă vin prin SMS: dezinstaleaz-o dacă nu ai pus-o chiar tu, cu un scop."));
        else if (f.smsRead && !f.smsApp && f.internet && costume != null)
            out.add(new Finding(true, 55, "Pare " + costume + ", dar cere să citească SMS-urile și nu vine dintr-un magazin oficial. Așa arată aplicațiile care fură codurile trimise de bancă. "
                + "Dezinstaleaz-o; dacă ai deschis-o deja, sună banca la numărul de pe card."));
        else if (f.smsRead && !f.smsApp && f.internet)
            out.add(new Finding(false, 25, "Citește SMS-urile și are internet, iar aplicația nu vine dintr-un magazin oficial. Codurile de la bancă vin prin SMS. "
                + "Unele aplicații au nevoie (backup, ceas, găsirea telefonului); dacă aceasta nu are, retrage-i permisiunea din Setări."));
        else if (f.smsRead && f.smsSend && !f.smsApp)
            out.add(new Finding(false, 12, "Citește și trimite SMS-uri, dar nu are acces la internet. Dacă nu are nevoie de ele, retrage permisiunea din Setări."));

        int spy = (f.smsRead ? 1 : 0) + (f.calls ? 1 : 0) + (f.location ? 1 : 0) + (f.mic ? 1 : 0) + (f.contacts ? 1 : 0) + (f.camera ? 1 : 0) + (f.notifications ? 1 : 0);
        if (f.hidden && f.internet && !f.keyboard && spy >= 3)
            out.add(new Finding(true, 55, "Arată ca o aplicație de urmărire: nu are iconiță în meniu, are internet și poate ajunge la " + reach(f) + ". Dacă nu tu ai pus-o, cineva te poate urmări. "
                + "Dacă te temi de cineva apropiat, cere ajutor înainte să o ștergi: ștergerea se poate observa."));

        if ("o aplicație de împrumuturi".equals(costume) && f.contacts && !f.smsRead)
            out.add(new Finding(false, 25, "Aplicație de împrumuturi din afara magazinului care îți cere contactele. Unele firme de acest fel îi sună apoi pe cei din agendă ca să te preseze."));

        if ("o aplicație de energie sau telefonie".equals(costume) && SystemDefense.investmentWord(f.label, "") != null)
            out.add(new Finding(true, 50, "Folosește numele unei firme mari ca să vândă „investiții”, dar nu vine dintr-un magazin oficial. Firmele de energie nu fac astfel de aplicații: nu depune bani."));

        if (f.redirectCalls && f.internet && "o aplicație de bancă".equals(costume))
            out.add(new Finding(true, 55, "Pare o aplicație de bancă și poate opri sau redirecționa apelurile pe care le faci: când suni la bancă, poți ajunge la hoți. Dezinstaleaz-o."));
        else if (f.redirectCalls && f.internet && f.overlay)
            out.add(new Finding(false, 20, "Vede apelurile înainte să le faci, le poate redirecționa și poate desena peste ecran. Are rost doar la o aplicație de telefon."));

        if (f.cardEmulation && f.internet)
            out.add(costume != null && !"o aplicație a statului".equals(costume)
                ? new Finding(true, 50, "Folosește NFC ca un card bancar, are internet și nu vine dintr-un magazin oficial. Așa funcționează aplicațiile care copiază cardul apropiat de telefon și plătesc cu el în altă parte. Nu apropia cardul de telefon.")
                : new Finding(false, 20, "Poate folosi NFC ca un card bancar și are internet. E normal la portofele și abonamente; altfel nu apropia cardul bancar de telefon."));

        if (f.installs && f.nestedApk)
            out.add(new Finding(costume != null, costume != null ? 45 : 25, "Are în interior o altă aplicație și cere dreptul să instaleze aplicații: așa aduc troienii partea periculoasă după instalare."));
        else if (f.installs && f.encryptedPayload && f.internet)
            out.add(new Finding(false, 25, "Are în interior un fișier criptat și cere dreptul să instaleze aplicații. Poate fi un mod de a aduce altceva pe telefon după instalare; refuză dacă îți cere să instalezi un „supliment”."));

        if (f.accessibility && !f.overlay && !f.smsRead && costume != null)
            out.add(new Finding(true, 45, "Pare " + costume + ", dar cere Accesibilitate: ar putea vedea tot ecranul și apăsa în locul tău. O astfel de aplicație nu are nevoie de asta. Nu porni accesul."));

        // 3.0.0: RemControl (Sept 2026) starts a local VPN so that Play Protect cannot reach the internet while the trojan is installed.
        // A VPN alone is normal; blockers and parental control also ask for Accessibility, so for them it is only told.
        // "Super VPN" or "Antivirus" is not enough: trojans call themselves exactly that.
        boolean guard = "parental".equals(f.type) || GUARD.matcher(MessageEngine.plain(f.label)).find();
        if (f.vpn && f.accessibility)
            out.add(guard ? new Finding(false, 20, "Are VPN propriu și cere Accesibilitate. E normal la unele aplicații de blocat reclame sau de control parental; pornește Accesibilitatea doar dacă știi exact de ce o cere.")
                : new Finding(true, 50, "Are VPN propriu și cere Accesibilitate, dar nu vine dintr-un magazin oficial. Troienii bancari noi (de exemplu RemControl) folosesc VPN-ul ca să blocheze Play Protect, "
                    + "iar Accesibilitatea ca să apese în locul tău. Nu porni niciunul dintre accesuri."));
        else if (f.vpn && f.installs && !guard && (costume != null || f.nestedApk || f.encryptedPayload))
            out.add(new Finding(true, 45, "Are VPN propriu și cere dreptul să instaleze aplicații, " + (costume != null ? "deși pare " + costume : "iar în interior are un fișier ascuns")
                + ". Așa lucrează instalatorul troianului RemControl: oprește Play Protect prin VPN, apoi aduce virusul."));

        // TrickMo C (May 2026): commands come through the TON network and the phone becomes a passage for the thieves' traffic
        if (f.accessibility && (f.tonProxy || f.tunnel))
            out.add(new Finding(true, 55, "Cere Accesibilitate și " + (f.tonProxy ? "are un proxy ascuns pentru rețeaua TON" : "poate folosi telefonul ca punct de trecere pentru traficul altora (tunel)")
                + ". Așa arată troianul bancar TrickMo: hoții îți controlează ecranul și fac plăți prin conexiunea ta."));

        if (f.keyboard && f.internet)
            out.add(new Finding(false, 10, "Tastatură din afara magazinului, cu acces la internet: ar putea trimite ce scrii, inclusiv parole. Folosește-o doar dacă ai încredere în cine a făcut-o."));
        return out;
    }

    private static String reach(Facts f) {
        List<String> l = new ArrayList<String>();
        if (f.smsRead) l.add("SMS-uri");
        if (f.calls) l.add("apeluri");
        if (f.location) l.add("locație");
        if (f.mic) l.add("microfon");
        if (f.camera) l.add("cameră");
        if (f.contacts) l.add("contacte");
        if (f.notifications) l.add("notificări");
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < l.size(); i++) b.append(i == 0 ? "" : i == l.size() - 1 ? " și " : ", ").append(l.get(i));
        return b.toString();
    }
}
