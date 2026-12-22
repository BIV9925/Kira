package com.kira.mobile;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * 2.8.0: puts together the small signs around the installation of an app. "Came through WhatsApp", "not from a store",
 * "got Accessibility five minutes later", "hid its icon": each is harmless alone; in a row they are how banking trojans
 * settle on a phone. Pure Java, tested offline; {@link AppWatch} collects the facts.
 */
final class InstallChain {
    /** Facts about one app; minutes are counted from the installation, -1 = unknown. */
    static final class Facts {
        /** Folder the APK came from ("/…/WhatsApp/Media/…"), or null. */
        String filePath;
        /** Name of the app that installed it by itself (neither a store nor Android's installer), or null. */
        String droppedBy;
        boolean sideloaded, a11yOn, notifOn, adminOn, smsGranted, overlayGranted, installGranted, hidden, packed, impostor;
        int a11yAfterMin = -1, notifAfterMin = -1;
    }

    static final class Result {
        final List<String> steps = new ArrayList<String>();
        int points;
        /** Which kinds of signs were found: where it came from / what power it got / how it hides. */
        boolean origin, power, stealth;
        /** Power over the phone together with a doubtful origin or hiding, and enough weight. */
        boolean suspicious() { return power && (origin || stealth) && steps.size() >= 4 && points >= 60; }
        boolean notable() { return power && (origin || stealth) && points >= 40; }
        String text() {
            StringBuilder b = new StringBuilder("Lanț de instalare ").append(suspicious() ? "tipic pentru troieni bancari: " : "de urmărit: ");
            for (int i = 0; i < steps.size(); i++) b.append(i == 0 ? "" : " → ").append(steps.get(i));
            return b.append(suspicious() ? ". Fiecare semn e mărunt, împreună sunt îngrijorătoare. Dacă nu ai cerut tu aplicația, oprește-i accesul și dezinstaleaz-o."
                : ". Nu dovedește nimic; verifică dacă aplicația chiar are nevoie de aceste drepturi.").toString();
        }
        private void add(int p, String s) { points = Math.min(90, points + p); steps.add(s); }
    }

    /** "WhatsApp", "Telegram"… for a file path, or null when it is just a download. */
    static String chatApp(String path) {
        if (path == null) return null;
        String p = path.toLowerCase(Locale.ROOT);
        if (p.contains("whatsapp")) return "WhatsApp";
        if (p.contains("telegram") || p.contains("challegram")) return "Telegram";
        if (p.contains("viber")) return "Viber";
        if (p.contains("bluetooth")) return "Bluetooth";
        return null;
    }

    static Result judge(Facts f) {
        Result r = new Result();
        if (!f.sideloaded) return r;
        String chat = chatApp(f.filePath);
        if (chat != null) { r.origin = true; r.add(20, "fișier primit prin " + chat); }
        else if (f.filePath != null) r.add(5, "fișier descărcat");
        if (f.droppedBy != null) { r.origin = true; r.add(30, "instalată de altă aplicație („" + f.droppedBy + "”)"); }
        else r.add(5, "instalată din afara magazinului");
        if (f.impostor) { r.origin = true; r.add(40, "se dă drept altă aplicație"); }
        if (f.a11yOn) { r.power = true; r.add(30 + fast(f.a11yAfterMin), "a primit Accesibilitate" + after(f.a11yAfterMin)); }
        if (f.notifOn) { r.power = true; r.add(20 + fast(f.notifAfterMin), "citește notificările" + after(f.notifAfterMin)); }
        if (f.adminOn) { r.power = true; r.add(25, "este administrator al telefonului"); }
        if (f.smsGranted) { r.power = true; r.add(20, "citește SMS-urile"); }
        if (f.overlayGranted) r.add(10, "desenează peste alte aplicații");
        if (f.installGranted) r.add(10, "poate instala alte aplicații");
        if (f.hidden) { r.stealth = true; r.add(25, "nu are iconiță în meniu"); }
        if (f.packed) { r.stealth = true; r.add(15, "își ascunde codul"); }
        return r;
    }

    private static int fast(int min) { return min >= 0 && min <= 60 ? 10 : 0; }
    private static String after(int min) { return min < 0 || min > 24 * 60 ? "" : min <= 1 ? " imediat" : min < 120 ? " după " + min + " minute" : " după " + min / 60 + " ore"; }
}
