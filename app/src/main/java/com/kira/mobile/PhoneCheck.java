package com.kira.mobile;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * 3.0.0: two things people forget about: security certificates added by hand (they let their owner read encrypted traffic) and apps
 * that hold Accessibility or notification access. Only reads what Android shows to every app.
 */
final class PhoneCheck {
    private PhoneCheck() {}

    static final int NOTIF_CERT = 9107;

    static final class Cert { String name, org, sha256; boolean known; long until; }
    static final class Holder { String pkg, label; boolean system, a11y, notif; }

    /** Certificate authorities installed by the user or by a company profile; the ones that come with Android are not listed. */
    static List<Cert> certs(Context c) {
        List<Cert> out = new ArrayList<Cert>();
        Set<String> ok = Prefs.of(c).getStringSet("known_cas", new HashSet<String>());
        try {
            KeyStore ks = KeyStore.getInstance("AndroidCAStore");
            ks.load(null, null);
            for (Enumeration<String> e = ks.aliases(); e.hasMoreElements(); ) {
                String alias = e.nextElement();
                if (!alias.startsWith("user:")) continue;
                Certificate x = ks.getCertificate(alias);
                if (!(x instanceof X509Certificate)) continue;
                X509Certificate cert = (X509Certificate) x;
                Cert r = new Cert();
                r.sha256 = Hashing.hex(Hashing.sha256Raw(cert.getEncoded()));
                String dn = cert.getSubjectX500Principal().getName();
                r.org = field(dn, "O");
                r.name = field(dn, "CN");
                if (r.name == null) r.name = r.org == null ? "Certificat fără nume" : r.org;
                r.until = cert.getNotAfter().getTime();
                r.known = ok.contains(r.sha256);
                out.add(r);
            }
        } catch (Exception ignored) {}
        return out;
    }

    private static String field(String dn, String key) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(?:^|,)" + key + "=((?:\\\\.|[^,\\\\])*)").matcher(dn);
        return m.find() ? m.group(1).replaceAll("\\\\(.)", "$1") : null;
    }

    /** Reads the certificates again and keeps the number of unknown ones, so that Acasă does not have to read them on the screen's thread. */
    static void refresh(Context c, boolean notify) {
        List<Cert> all = certs(c);
        Set<String> now = new HashSet<String>();
        int strange = 0; String fresh = null;
        Set<String> before = Prefs.of(c).getStringSet("seen_cas", null);
        for (Cert x : all) {
            now.add(x.sha256);
            if (!x.known) strange++;
            if (!x.known && before != null && !before.contains(x.sha256)) fresh = x.name;
        }
        int old = strange(c);
        Prefs.of(c).edit().putStringSet("seen_cas", now).putInt("strange_cas", strange).apply();
        if (fresh != null) {
            History.add(c, History.DETECTION, "Certificat nou în telefon: " + fresh, "Poate permite citirea traficului criptat din browser.", null);
            if (notify) Notifier.threat(c, NOTIF_CERT, "Certificat nou în telefon: " + fresh, "Cine l-a pus poate citi ce scrii pe unele site-uri. Dacă nu l-ai pus tu, deschide Kira și urmează pașii.", "home");
        }
        if (strange == 0) Notifier.cancel(c, NOTIF_CERT);
        if (old != strange) { FindingsStore.version++; ScanEngine.changed(); }
    }

    static int strange(Context c) { return Prefs.of(c).getInt("strange_cas", 0); }

    /** "Știu de el": this certificate is no longer reported. */
    static void accept(Context c, String sha256) {
        Set<String> s = new HashSet<String>(Prefs.of(c).getStringSet("known_cas", new HashSet<String>()));
        s.add(sha256);
        Prefs.of(c).edit().putStringSet("known_cas", s).apply();
    }

    /** Apps with Accessibility or notification access now, the ones installed by the user first. */
    /** false when Android did not let Kira read who has these accesses: then an empty list says nothing. */
    static boolean readable(Context c) { return AppWatch.holders(c, AppWatch.A11Y) != null && AppWatch.holders(c, AppWatch.NOTIF) != null; }

    static List<Holder> holders(Context c) {
        java.util.Map<String, Holder> m = new java.util.LinkedHashMap<String, Holder>();
        java.util.Set<String> a11y = AppWatch.holders(c, AppWatch.A11Y), notif = AppWatch.holders(c, AppWatch.NOTIF);       // null = Android did not let Kira read it
        if (a11y != null) for (String p : a11y) of(m, p).a11y = true;
        if (notif != null) for (String p : notif) of(m, p).notif = true;
        PackageManager pm = c.getPackageManager();
        List<Holder> out = new ArrayList<Holder>();
        for (Holder h : m.values()) {
            if (h.pkg.equals(c.getPackageName())) continue;
            try {
                ApplicationInfo ai = pm.getApplicationInfo(h.pkg, 0);
                h.label = String.valueOf(ai.loadLabel(pm));
                h.system = (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
            } catch (PackageManager.NameNotFoundException e) { continue; }       // uninstalled, only its name is left in the setting
            out.add(h);
        }
        java.util.Collections.sort(out, (a, b) -> a.system != b.system ? (a.system ? 1 : -1) : a.a11y != b.a11y ? (a.a11y ? -1 : 1) : a.label.compareToIgnoreCase(b.label));
        return out;
    }

    private static Holder of(java.util.Map<String, Holder> m, String pkg) {
        Holder h = m.get(pkg);
        if (h == null) { h = new Holder(); h.pkg = pkg; h.label = pkg; m.put(pkg, h); }
        return h;
    }
}
