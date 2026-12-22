package com.kira.mobile;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * 2.8.0: what one version of an app could do, and what the next version can do in addition. Some viruses are clean when
 * installed and turn dangerous through an update. Pure Java (the storage is in {@link AppWatch}), tested offline.
 */
final class AppHistory {
    static final class Snapshot {
        long code, time;
        String name = "", cert = "";
        boolean store, a11y, notif, admin, hidden, packed;
        /** Sensitive permissions requested, and Kira rules matched in the code. */
        final Set<String> perms = new TreeSet<String>(), rules = new TreeSet<String>();

        String encode() {
            return code + "\t" + time + "\t" + clean(name) + "\t" + clean(cert) + "\t" + (store ? "s" : "") + (a11y ? "a" : "") + (notif ? "n" : "") + (admin ? "d" : "")
                + (hidden ? "h" : "") + (packed ? "p" : "") + "\t" + join(perms) + "\t" + join(rules);
        }
        static Snapshot decode(String l) {
            String[] p = l == null ? new String[0] : l.split("\t", -1);
            if (p.length != 7) return null;
            Snapshot s = new Snapshot();
            try { s.code = Long.parseLong(p[0]); s.time = Long.parseLong(p[1]); } catch (NumberFormatException e) { return null; }
            s.name = p[2]; s.cert = p[3];
            s.store = p[4].contains("s"); s.a11y = p[4].contains("a"); s.notif = p[4].contains("n"); s.admin = p[4].contains("d");
            s.hidden = p[4].contains("h"); s.packed = p[4].contains("p");
            for (String x : p[5].split(",")) if (!x.isEmpty()) s.perms.add(x);
            for (String x : p[6].split(",")) if (!x.isEmpty()) s.rules.add(x);
            return s;
        }
        private static String clean(String s) { return s == null ? "" : s.replaceAll("[\\p{Cntrl}]", " "); }
        private static String join(Collection<String> c) { StringBuilder b = new StringBuilder(); for (String x : c) { if (b.length() > 0) b.append(','); b.append(x); } return b.toString(); }
    }

    static final class Diff {
        final List<String> changes = new ArrayList<String>();
        int points;
        void add(int p, String text) { points = Math.min(80, points + p); changes.add(text); }
        String text(Snapshot old) {
            StringBuilder b = new StringBuilder("Față de versiunea dinainte (").append(old.name.isEmpty() ? String.valueOf(old.code) : old.name).append("), aplicația ");
            for (int i = 0; i < changes.size(); i++) b.append(i == 0 ? "" : i == changes.size() - 1 ? " și " : ", ").append(changes.get(i));
            return b.append('.').toString();
        }
    }

    /** permission -> {points, plain words} */
    private static final String[][] WATCHED = {
        {"android.permission.READ_SMS", "20", "cere să citească SMS-urile"}, {"android.permission.RECEIVE_SMS", "20", "cere să primească SMS-urile"},
        {"android.permission.SEND_SMS", "15", "cere să trimită SMS-uri"}, {"android.permission.SYSTEM_ALERT_WINDOW", "15", "cere să deseneze peste alte aplicații"},
        {"android.permission.REQUEST_INSTALL_PACKAGES", "15", "cere să instaleze alte aplicații"}, {"android.permission.READ_CALL_LOG", "15", "cere jurnalul de apeluri"},
        {"android.permission.READ_CONTACTS", "5", "cere contactele"}, {"android.permission.RECORD_AUDIO", "10", "cere microfonul"},
        {"android.permission.CAMERA", "5", "cere camera"}, {"android.permission.ACCESS_BACKGROUND_LOCATION", "10", "cere locația în fundal"},
        {"android.permission.ACCESS_FINE_LOCATION", "5", "cere locația exactă"}, {"android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION", "15", "poate filma ecranul"},
        {"android.permission.QUERY_ALL_PACKAGES", "5", "cere lista aplicațiilor instalate"}};

    static boolean watched(String perm) { for (String[] w : WATCHED) if (w[0].equals(perm)) return true; return false; }

    /** What became more dangerous from one version to the next; an empty list when nothing did. */
    static Diff compare(Snapshot old, Snapshot now) {
        Diff d = new Diff();
        if (old == null || now == null) return d;
        if (!old.cert.isEmpty() && !now.cert.isEmpty() && !old.cert.equals(now.cert)) d.add(25, "este semnată de altcineva (a fost dezinstalată și înlocuită)");
        if (old.store && !now.store) d.add(15, "nu mai vine dintr-un magazin oficial");
        if (!old.a11y && now.a11y) d.add(30, "are acum un serviciu de Accesibilitate (poate vedea și controla ecranul)");
        if (!old.notif && now.notif) d.add(20, "poate citi notificările");
        if (!old.admin && now.admin) d.add(25, "cere drepturi de administrator");
        if (!old.hidden && now.hidden) d.add(40, "și-a ascuns iconița");
        if (!old.packed && now.packed) d.add(30, "își ascunde codul");
        boolean sms = false;
        for (String[] w : WATCHED) if (now.perms.contains(w[0]) && !old.perms.contains(w[0])) {
            boolean isSms = w[0].endsWith("_SMS") && !w[0].contains("SEND");
            if (isSms && sms) continue;      // read + receive: one line is enough
            sms |= isSms;
            d.add(Integer.parseInt(w[1]), w[2]);
        }
        int code = 0;
        for (String r : now.rules) if (!old.rules.contains(r)) code++;
        if (code > 0) d.add(Math.min(30, 15 * code), code == 1 ? "are un comportament riscant nou în cod" : "are " + code + " comportamente riscante noi în cod");
        return d;
    }
}
