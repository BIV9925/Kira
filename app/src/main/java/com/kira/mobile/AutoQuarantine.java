package com.kira.mobile;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;

import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * 2.6.0: automatic protection when Kira finds CONFIRMED malware (see {@link Verdict#autoIsolate()}).
 * <ul>
 *  <li>Files (downloads, pictures, archives, APKs that are not installed): moved at once into Kira's private quarantine,
 *      masked so they cannot be opened or installed by mistake. Restorable from Fișiere › Carantină.</li>
 *  <li>Installed apps: Android does not let any app remove another one silently. Kira asks for the uninstall right away
 *      (notification with an "Dezinstalează" button) and the user confirms it.</li>
 *  <li>Dangerous sites: added to Kira's own block list; the web filter refuses them when it is on.</li>
 * </ul>
 * On by default; can be turned off in Setări.
 */
final class AutoQuarantine {
    private AutoQuarantine() {}

    static boolean enabled(Context c) { return Prefs.of(c).getBoolean("auto_quarantine", true); }

    static final int NONE = 0, ISOLATED = 1, NOT_REMOVED = 2;

    /**
     * Isolates the file when the verdict is confirmed malware and the setting is on. The explanation is added as the
     * first reason; when the original is gone, {@code v.uri} becomes null (nothing left to put in quarantine).
     */
    static int fileFound(Context c, Verdict v, Uri uri, boolean notify) {
        if (uri == null || !v.autoIsolate() || !enabled(c) || Quarantine.wasRestored(c, v.sha256)) return NONE;
        int result = NOT_REMOVED;
        String msg;
        boolean ok = false;
        try {
            boolean deleted = new Quarantine(c).isolate(uri, v);
            ok = true;
            if (deleted) { result = ISOLATED; v.uri = null; FindingsStore.fileGone(c, uri.toString()); }
            msg = deleted ? "Izolat automat: Kira a mutat fișierul în carantină (nu mai poate fi deschis sau instalat). Îl poți restaura din Fișiere › Carantină."
                : "Kira a pus o copie în carantină, dar NU a putut șterge originalul (lipsește accesul la acel dosar). Șterge-l tu acum.";
            History.add(c, History.ACTION, "Carantină automată: " + v.target, msg, ScanEngine.sourcesOf(v));
        } catch (Exception e) {
            msg = "Kira a încercat să izoleze fișierul automat, dar nu a reușit (" + e.getMessage() + "). Nu-l deschide; mută-l manual în carantină sau șterge-l.";
        }
        v.reasons.add(0, msg);
        v.category = ok ? "Izolat automat în carantină" : v.category;
        if (notify) Notifier.threat(c, ("q" + v.target).hashCode(), (ok ? "Kira a izolat un fișier periculos: " : "Fișier periculos: ") + v.target, msg, "files");
        return result;
    }

    /** Installed app with confirmed malware: strong notification whose button opens Android's uninstall screen. */
    static void appFound(Context c, Verdict v, String pkg) {
        if (pkg == null || !v.autoIsolate() || !enabled(c)) return;
        if (v.stalkerware) {
            // 2.8.0: removing a spy app can alert the person who installed it: explain first, do not push the uninstall button
            Notifier.threat(c, pkg.hashCode() ^ 0x51, "Aplicație de spionaj: " + v.target,
                "Cineva poate vedea mesajele sau locația ta. Deschide Kira și citește detaliile înainte să o dezinstalezi: persoana care a pus-o poate afla.", "apps", true);
            History.add(c, History.DETECTION, "Aplicație de spionaj: " + v.target, ScanEngine.firstReason(v), ScanEngine.sourcesOf(v));
            return;
        }
        Intent del = new Intent(Intent.ACTION_DELETE, Uri.parse("package:" + pkg)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        Notifier.threatAction(c, pkg.hashCode() ^ 0x51, "Malware confirmat: " + v.target,
            "Atinge ca să o dezinstalezi acum. Android nu permite nici unei aplicații să șteargă singură alta, așa că trebuie să confirmi tu. "
                + "Până atunci nu o deschide. Dacă dezinstalarea e blocată, scoate-o întâi din Setări › Securitate › Administratori dispozitiv.", del);
        History.add(c, History.ACTION, "Cerută dezinstalarea: " + v.target, "Malware confirmat; Kira a cerut dezinstalarea.", ScanEngine.sourcesOf(v));
    }

    // ------------------------------------------------------------------ sites

    static Set<String> blocked(Context c) { return new HashSet<String>(Prefs.of(c).getStringSet("blocked_sites", new HashSet<String>())); }

    /** Adds a dangerous site to the web filter's block list. @return true when it was not there yet. */
    static boolean blockSite(Context c, String host) {
        if (host == null || host.isEmpty()) return false;
        Set<String> s = blocked(c);
        if (!s.add(host.toLowerCase(Locale.ROOT))) return false;
        Prefs.of(c).edit().putStringSet("blocked_sites", s).apply();
        WebFilterVpn.settingsChanged(c);
        return true;
    }

    static void unblockAll(Context c) { Prefs.of(c).edit().remove("blocked_sites").apply(); WebFilterVpn.settingsChanged(c); }

    /** True when host or one of its parent domains is on the user's block list. */
    static boolean isBlocked(Set<String> list, String host) {
        if (list.isEmpty() || host == null) return false;
        String h = host;
        while (true) {
            if (list.contains(h)) return true;
            int dot = h.indexOf('.');
            if (dot < 0) return false;
            h = h.substring(dot + 1);
        }
    }

    /** Link result: block the site automatically when it is dangerous. @return a line for the user or null. */
    static String linkFound(Context c, Verdict v) {
        if (v.blockHost == null || !enabled(c)) return null;
        if (v.level != Verdict.Level.MALWARE) return null;   // "Phishing probabil" gets a button instead
        boolean added = blockSite(c, v.blockHost);
        String msg = "Kira a adăugat " + v.blockHost + " pe lista de site-uri blocate" + (WebFilterVpn.isRunning()
            ? ": filtrul web îl blochează pe tot telefonul." : ". Se aplică atunci când pornești filtrul web din Setări.");
        if (added) History.add(c, History.ACTION, "Site blocat: " + v.blockHost, null, null);
        return msg;
    }
}
