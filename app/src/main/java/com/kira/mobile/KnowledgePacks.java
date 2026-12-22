package com.kira.mobile;

import android.content.Context;
import android.database.sqlite.SQLiteDatabase;
import android.net.Uri;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 2.4.0: installs, applies and rolls back Kira Knowledge Packs (see {@link KnowledgePack} for the format and checks).
 * Files live in the app's private folder: files/packs/active (in use), files/packs/previous (backup for rollback).
 * Hashes, domains, packages and certificates of the active pack are copied into the local SQLite database with
 * source "pack", so they can be removed exactly on rollback. Nothing here uses the internet.
 */
final class KnowledgePacks {
    private KnowledgePacks() {}

    static final String DB_SOURCE = "pack";

    static final class Result {
        boolean ok; String message;
        /** Set when the pack is validly signed by a key Kira does not know yet: the user may choose to trust it. */
        byte[] unknownKey;
    }

    private static File root(Context c) { return new File(c.getFilesDir(), "packs"); }

    /** A file of the active pack, or null if there is no pack or it does not contain that file. */
    static File activeFile(Context c, String path) {
        File f = new File(new File(root(c), "active"), path);
        return f.isFile() ? f : null;
    }

    /** All files of the active pack under a folder (e.g. "rules/yara/"). */
    static List<File> activeFiles(Context c, String folder) {
        File d = new File(new File(root(c), "active"), folder);
        File[] l = d.listFiles();
        List<File> out = new ArrayList<File>();
        if (l != null) for (File f : l) if (f.isFile()) out.add(f);
        Collections.sort(out);
        return out;
    }

    static KnowledgePack active(Context c) { return KnowledgePack.installed(new File(root(c), "active")); }
    static KnowledgePack previous(Context c) { return KnowledgePack.installed(new File(root(c), "previous")); }

    // ------------------------------------------------------------------ exceptions (anti false positive)

    private static volatile Set<String> allowHashes, allowDomains, allowPackages, disabled;

    private static Set<String> set(Context c, String path, boolean firstToken) {
        Set<String> out = new HashSet<String>();
        File f = activeFile(c, path);
        if (f == null) return out;
        try {
            for (String l : KnowledgePack.lines(f)) {
                String v = firstToken ? l.split("\\|")[0].trim() : l.trim();
                out.add(v.toLowerCase(Locale.ROOT));
                if (!firstToken) out.add(l.replaceAll("\\s+", ""));
            }
        } catch (Exception ignored) {}
        return out;
    }

    static boolean allowedHash(Context c, String sha) {
        if (sha == null) return false;
        Set<String> s = allowHashes;
        if (s == null) allowHashes = s = set(c, "lists/allow_hashes.txt", true);
        return s.contains(sha.toLowerCase(Locale.ROOT));
    }

    /** The host or one of its parent domains is marked safe by the pack. */
    static boolean allowedDomain(Context c, String host) {
        if (host == null) return false;
        Set<String> s = allowDomains;
        if (s == null) allowDomains = s = set(c, "lists/allow_domains.txt", true);
        if (s.isEmpty()) return false;
        String h = host.toLowerCase(Locale.ROOT);
        while (h.indexOf('.') > 0) { if (s.contains(h)) return true; h = h.substring(h.indexOf('.') + 1); }
        return false;
    }

    /** "package" or "package|certificate-sha256" from lists/allow_packages.txt. */
    static boolean allowedPackage(Context c, String pkg, String certSha) {
        if (pkg == null) return false;
        Set<String> s = allowPackages;
        if (s == null) allowPackages = s = set(c, "lists/allow_packages.txt", false);
        if (s.isEmpty()) return false;
        String p = pkg.toLowerCase(Locale.ROOT);
        return s.contains(p) || (certSha != null && s.contains(p + "|" + certSha.toLowerCase(Locale.ROOT)));
    }

    /** Rule ids (content rules and YARA rules) switched off by the pack. */
    static Set<String> disabledRules(Context c) {
        Set<String> s = disabled;
        if (s == null) {
            s = new HashSet<String>();
            File f = activeFile(c, "rules/disabled_rules.txt");
            if (f != null) try { for (String l : KnowledgePack.lines(f)) s.add(l.trim()); } catch (Exception ignored) {}
            disabled = s;
        }
        return s;
    }

    private static void clearCaches() { allowHashes = null; allowDomains = null; allowPackages = null; disabled = null; }

    // ------------------------------------------------------------------ trusted publisher keys

    /** Keys bundled in assets/keys/*.pem (the publisher's, added at build time) plus keys the user chose to trust. */
    static List<byte[]> trustedKeys(Context c) {
        List<byte[]> out = new ArrayList<byte[]>();
        try {
            String[] names = c.getAssets().list("keys");
            if (names != null) for (String n : names) {
                if (!n.endsWith(".pem")) continue;
                try (InputStream in = c.getAssets().open("keys/" + n)) {
                    byte[] der = KnowledgePack.pemToDer(new String(readAll(in, 64 * 1024), "US-ASCII"));
                    if (der != null) out.add(der);
                }
            }
        } catch (Exception ignored) {}
        for (String b64 : Prefs.of(c).getStringSet("pack_keys", new HashSet<String>())) {
            try { out.add(java.util.Base64.getDecoder().decode(b64)); } catch (Exception ignored) {}
        }
        return out;
    }

    static List<String> trustedFingerprints(Context c) {
        List<String> out = new ArrayList<String>();
        for (byte[] k : trustedKeys(c)) out.add(KnowledgePack.fingerprint(k));
        return out;
    }

    static void trustKey(Context c, byte[] spki) {
        Set<String> s = new HashSet<String>(Prefs.of(c).getStringSet("pack_keys", new HashSet<String>()));
        s.add(java.util.Base64.getEncoder().encodeToString(spki));
        Prefs.of(c).edit().putStringSet("pack_keys", s).apply();
    }

    static void forgetUserKeys(Context c) { Prefs.of(c).edit().remove("pack_keys").apply(); }

    // ------------------------------------------------------------------ install / rollback / remove

    /** Verifies and installs a pack chosen by the user. Runs on a worker thread. */
    static synchronized Result install(Context c, Uri uri) {
        Result r = new Result();
        File tmp = new File(c.getCacheDir(), "pack-import.kpack");
        try {
            try (InputStream in = c.getContentResolver().openInputStream(uri)) {
                if (in == null) throw new KnowledgePack.PackException("Fișierul nu poate fi deschis.");
                copyLimited(in, tmp, KnowledgePack.MAX_PACK);
            }
            r = installFile(c, tmp);
        } catch (KnowledgePack.PackException e) {
            r.ok = false; r.message = e.getMessage(); r.unknownKey = e.untrustedKey ? e.key : null;
        } catch (Exception e) {
            r.ok = false; r.message = "Importul a eșuat: " + e.getMessage();
        } finally { tmp.delete(); }
        return r;
    }

    static synchronized Result installFile(Context c, File packFile) throws KnowledgePack.PackException {
        Result r = new Result();
        try (InputStream in = c.getAssets().open("rules/message_rules.txt")) { KnowledgePack.baseMessageRules = readAll(in, 4 << 20); }
        catch (Exception ignored) {}
        File root = root(c); root.mkdirs();
        File staging = new File(root, "staging");
        KnowledgePack p = KnowledgePack.verifyAndExtract(packFile, staging, trustedKeys(c), (int) BuildInfo.versionCode(c));
        KnowledgePack cur = active(c);
        if (cur != null && cur.id.equals(p.id) && KnowledgePack.compareVersions(p.version, cur.version) <= 0) {
            KnowledgePack.deleteTree(staging);
            throw new KnowledgePack.PackException("Ai deja versiunea " + cur.version + " a pachetului „" + p.id + "”. Kira nu instalează o versiune mai veche sau aceeași "
                + "(protecție împotriva retrogradării). Pentru a reveni la versiunea anterioară folosește „Revino la pachetul anterior”.");
        }
        KnowledgePack.promote(root);
        try {
            apply(c);
        } catch (Exception e) {
            // the new pack could not be applied: go back to the previous one automatically
            KnowledgePack.rollback(root);
            try { apply(c); } catch (Exception ignored) {}
            throw new KnowledgePack.PackException("Pachetul nu a putut fi aplicat (" + e.getMessage() + "). Kira a revenit automat la starea anterioară.");
        }
        r.ok = true;
        r.message = "Instalat: „" + p.id + "” versiunea " + p.version + (p.description.isEmpty() ? "" : "\n" + p.description)
            + "\nSemnat cu cheia " + shortFp(p.keyFingerprint) + "\n" + summary(c);
        History.add(c, History.ACTION, "Pachet de cunoștințe instalat: " + p.id + " " + p.version, null, null);
        return r;
    }

    /** Goes back to the previous pack. */
    static synchronized String rollback(Context c) {
        KnowledgePack prev = previous(c);
        if (prev == null) return "Nu există o versiune anterioară salvată.";
        if (!KnowledgePack.rollback(root(c))) return "Revenirea a eșuat.";
        try { apply(c); } catch (Exception e) { return "Revenit, dar aplicarea a eșuat: " + e.getMessage(); }
        History.add(c, History.ACTION, "Pachet de cunoștințe: revenire la " + prev.id + " " + prev.version, null, null);
        return "Revenit la „" + prev.id + "” versiunea " + prev.version + ".";
    }

    /** Removes every pack: Kira works only with what is built into the app. */
    static synchronized String removeAll(Context c) {
        KnowledgePack.deleteTree(root(c));
        try { apply(c); } catch (Exception e) { return "Șters, dar curățarea bazei a eșuat: " + e.getMessage(); }
        History.add(c, History.ACTION, "Pachetele de cunoștințe au fost eliminate", null, null);
        return "Pachetul a fost eliminat. Kira folosește doar baza inclusă în aplicație.";
    }

    /** Copies the active pack's lists into the database (replacing the previous pack's rows) and reloads every rule set. */
    static void apply(Context c) throws Exception {
        KiraDatabase db = KiraDatabase.get(c);
        SQLiteDatabase w = db.beginBulk();
        boolean ok = false;
        try {
            KiraDatabase.deleteSource(w, DB_SOURCE);
            File f;
            if ((f = activeFile(c, "lists/hashes.txt")) != null) for (String l : KnowledgePack.lines(f)) {
                String[] p = l.split("\\|", 2);
                KiraDatabase.packHash(w, p[0].trim(), p.length > 1 ? p[1].trim() : "Malware (pachet Kira)", DB_SOURCE);
            }
            if ((f = activeFile(c, "lists/domains.txt")) != null) for (String l : KnowledgePack.lines(f)) {
                String[] p = l.split("\\|", 2);
                KiraDatabase.putDomain(w, p[0].trim().toLowerCase(Locale.ROOT), p.length > 1 ? p[1].trim().toLowerCase(Locale.ROOT) : "threat", DB_SOURCE);
            }
            if ((f = activeFile(c, "lists/packages.txt")) != null) for (String l : KnowledgePack.lines(f)) {
                String[] p = l.split("\\|", 2);
                KiraDatabase.packPackage(w, p[0].trim(), p.length > 1 ? p[1].trim() : "Aplicație malware (pachet Kira)", DB_SOURCE);
            }
            if ((f = activeFile(c, "lists/certs.txt")) != null) for (String l : KnowledgePack.lines(f)) {
                String[] p = l.split("\\|", 2);
                KiraDatabase.packCert(w, p[0].trim().replace(":", ""), p.length > 1 ? p[1].trim() : "Certificat folosit de malware (pachet Kira)", DB_SOURCE);
            }
            KnowledgePack a = active(c);
            KiraDatabase.putMeta(w, "pack", a == null ? "" : a.id + " " + a.version);
            ok = true;
        } finally { db.endBulk(w, ok); }
        clearCaches();
        ContentRules.reload(c);
        LinkAnalyzer.reloadRules();
        AppScanner.reloadLists();
        ScanCache.get(c).clear();
        KiraDatabase.invalidateStats(c);
    }

    /** "12 reguli de mesaje, 3 reguli YARA, 1 200 domenii…" for the screen. */
    static String summary(Context c) {
        List<String> parts = new ArrayList<String>();
        try {
            File f;
            if ((f = activeFile(c, "rules/message_rules.txt")) != null) parts.add(countRules(f) + " reguli de mesaje");
            if ((f = activeFile(c, "rules/content_rules.txt")) != null) parts.add(KnowledgePack.lines(f).size() + " reguli de conținut");
            int y = 0; for (File x : activeFiles(c, "rules/yara/")) { try (InputStream in = new java.io.FileInputStream(x)) { y += new YaraLite(in).size(); } }
            if (y > 0) parts.add(y + " reguli YARA");
            if ((f = activeFile(c, "lists/hashes.txt")) != null) parts.add(KnowledgePack.lines(f).size() + " semnături de fișiere");
            if ((f = activeFile(c, "lists/domains.txt")) != null) parts.add(KnowledgePack.lines(f).size() + " domenii");
            if ((f = activeFile(c, "lists/packages.txt")) != null) parts.add(KnowledgePack.lines(f).size() + " pachete Android");
            if ((f = activeFile(c, "lists/certs.txt")) != null) parts.add(KnowledgePack.lines(f).size() + " certificate");
            if ((f = activeFile(c, "lists/known_apps.txt")) != null) parts.add(KnowledgePack.lines(f).size() + " aplicații reale (anti-impostori)");
            if ((f = activeFile(c, "lists/code_prints.txt")) != null) parts.add(KnowledgePack.lines(f).size() + " amprente de cod");
            int ex = 0;
            for (String n : new String[]{"lists/allow_hashes.txt", "lists/allow_domains.txt", "lists/allow_packages.txt", "rules/disabled_rules.txt"})
                if ((f = activeFile(c, n)) != null) ex += KnowledgePack.lines(f).size();
            if (ex > 0) parts.add(ex + " excepții anti-fals-pozitiv");
        } catch (Exception ignored) {}
        if (parts.isEmpty()) return "";
        StringBuilder b = new StringBuilder("Conține: ");
        for (int i = 0; i < parts.size(); i++) { if (i > 0) b.append(", "); b.append(parts.get(i)); }
        return b.toString();
    }

    private static int countRules(File f) throws Exception {
        int n = 0;
        for (String l : KnowledgePack.lines(f)) if (!l.startsWith("@") && !l.startsWith("%") && !l.startsWith("version") && l.contains("|")) n++;
        return n;
    }

    static String shortFp(String fp) { return fp == null ? "?" : fp.length() > 23 ? fp.substring(0, 23) + "…" : fp; }

    private static void copyLimited(InputStream in, File out, long max) throws Exception {
        long n = 0;
        try (java.io.OutputStream o = new java.io.FileOutputStream(out)) {
            byte[] buf = new byte[65536]; int r;
            while ((r = in.read(buf)) > 0) { n += r; if (n > max) throw new KnowledgePack.PackException("Pachetul e prea mare."); o.write(buf, 0, r); }
        }
    }

    private static byte[] readAll(InputStream in, int max) throws Exception {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        byte[] buf = new byte[8192]; int n;
        while ((n = in.read(buf)) > 0) { b.write(buf, 0, n); if (b.size() > max) break; }
        return b.toByteArray();
    }
}
