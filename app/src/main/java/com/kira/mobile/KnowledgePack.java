package com.kira.mobile;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * 2.4.0: a Kira Knowledge Pack (.kpack): an offline update of Kira's knowledge without reinstalling the app.
 *
 * A pack is a ZIP file with:
 *   manifest.txt   format, id, version, min_app, description and, for every other file, its SHA-256 and size
 *   manifest.sig   signature of manifest.txt (ECDSA P-256 or RSA, SHA-256), made with the publisher's PRIVATE key
 *   key.pem        the publisher's PUBLIC key (only to show its fingerprint; it is trusted only if Kira already knows it)
 *   rules/...      message_rules.txt, content_rules.txt, disabled_rules.txt, yara/*.yar
 *   lists/...      hashes.txt, domains.txt, packages.txt, certs.txt, allow_hashes.txt, allow_domains.txt, allow_packages.txt,
 *                known_apps.txt, code_prints.txt (these two: Kira 2.8.0 or newer)
 *
 * Before anything is installed: the signature must verify with a TRUSTED key, every file must match its SHA-256,
 * no file may be missing or extra, paths may not leave the pack, sizes are limited and every rule file must load
 * without errors. Pure Java: the whole check is tested offline (tools/tests).
 */
final class KnowledgePack {
    static final String FORMAT = "kira-pack-1";
    static final long MAX_PACK = 60L * 1024 * 1024, MAX_FILE = 40L * 1024 * 1024, MAX_TOTAL = 200L * 1024 * 1024;
    static final int MAX_FILES = 400;
    private static final Pattern PATH = Pattern.compile("(?:rules/(?:message_rules\\.txt|content_rules\\.txt|disabled_rules\\.txt|yara/[A-Za-z0-9_.-]+\\.yara?)"
        + "|lists/(?:hashes|domains|packages|certs|allow_hashes|allow_domains|allow_packages|known_apps|code_prints)\\.txt|README\\.txt)");

    String id = "", version = "", created = "", description = "";
    int minApp;
    /** path -> {sha256, size} */
    final Map<String, String[]> files = new LinkedHashMap<String, String[]>();
    String keyFingerprint;
    /** The app's own message rules (set by KnowledgePacks / tests), used to validate a pack's message rules. */
    static volatile byte[] baseMessageRules;

    static final class PackException extends Exception {
        final boolean untrustedKey; final byte[] key;
        PackException(String m) { super(m); untrustedKey = false; key = null; }
        PackException(String m, byte[] key) { super(m); untrustedKey = true; this.key = key; }
    }

    // ------------------------------------------------------------------ reading + verification

    /**
     * Verifies the pack and extracts it into {@code dest} (which must be empty or missing).
     * @param trusted public keys (X.509 SubjectPublicKeyInfo, DER) Kira trusts
     */
    static KnowledgePack verifyAndExtract(File packFile, File dest, List<byte[]> trusted, int appVersionCode) throws PackException {
        if (packFile.length() > MAX_PACK) throw new PackException("Pachetul e prea mare (peste " + (MAX_PACK >> 20) + " MB).");
        ZipFile zip;
        try { zip = new ZipFile(packFile); } catch (Exception e) { throw new PackException("Nu este un pachet Kira valid (nu e o arhivă ZIP)."); }
        try {
            byte[] manifest = read(zip, "manifest.txt", 1 << 20);
            byte[] sig = read(zip, "manifest.sig", 16 * 1024);
            byte[] keyPem = readOptional(zip, "key.pem", 16 * 1024);
            if (manifest == null || sig == null) throw new PackException("Pachetul nu are manifest sau semnătură: nu poate fi verificat, deci nu se instalează.");
            KnowledgePack p = parseManifest(new String(manifest, StandardCharsets.UTF_8));

            // 1. signature with a trusted key
            boolean ok = false;
            for (byte[] k : trusted) if (verify(k, manifest, sig)) { ok = true; p.keyFingerprint = fingerprint(k); break; }
            if (!ok) {
                byte[] own = keyPem == null ? null : pemToDer(new String(keyPem, StandardCharsets.US_ASCII));
                if (own != null && verify(own, manifest, sig))
                    throw new PackException("Pachetul este semnat corect, dar cu o cheie pe care Kira nu o cunoaște:\n" + fingerprint(own), own);
                throw new PackException("Semnătura pachetului NU este validă: pachetul a fost modificat sau nu provine de la un editor de încredere. Nu se instalează.");
            }
            if (p.minApp > appVersionCode) throw new PackException("Pachetul are nevoie de o versiune mai nouă a Kira (cod " + p.minApp + ").");

            // 3.0.0: all files together, before anything is written
            long total = 0;
            for (String[] f : p.files.values()) total += Long.parseLong(f[1]);
            if (total > MAX_TOTAL) throw new PackException("Pachetul se dezarhivează la peste " + (MAX_TOTAL >> 20) + " MB: nu se instalează.");
            if (total > 20L * 1024 * 1024 && total / Math.max(1, packFile.length()) > 100) throw new PackException("Pachetul e comprimat neobișnuit de mult (posibilă „bombă ZIP”): nu se instalează.");
            if (p.files.size() > MAX_FILES) throw new PackException("Prea multe fișiere în pachet.");

            // 2. exactly the listed files, each with the right fingerprint
            if (dest.exists()) deleteTree(dest);
            if (!dest.mkdirs()) throw new PackException("Nu pot crea folderul temporar.");
            if (SafeCopy.room(dest) < total + SafeCopy.RESERVE) throw new PackException("Nu e destul spațiu liber pentru pachet.");
            int count = 0;
            for (Enumeration<? extends ZipEntry> en = zip.entries(); en.hasMoreElements(); ) {
                ZipEntry e = en.nextElement();
                String n = e.getName();
                if (e.isDirectory() || n.equals("manifest.txt") || n.equals("manifest.sig") || n.equals("key.pem")) continue;
                if (!p.files.containsKey(n)) throw new PackException("Fișier nedeclarat în manifest: " + n);
                if (++count > MAX_FILES) throw new PackException("Prea multe fișiere în pachet.");
            }
            for (Map.Entry<String, String[]> f : p.files.entrySet()) {
                ZipEntry e = zip.getEntry(f.getKey());
                if (e == null) throw new PackException("Lipsește fișierul " + f.getKey());
                long size = Long.parseLong(f.getValue()[1]);
                File out = new File(dest, f.getKey());
                if (!out.getCanonicalPath().startsWith(dest.getCanonicalPath() + File.separator)) throw new PackException("Cale nepermisă: " + f.getKey());
                out.getParentFile().mkdirs();
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                long n = 0;
                try (InputStream in = zip.getInputStream(e); OutputStream o = new FileOutputStream(out)) {
                    byte[] buf = new byte[65536]; int r;
                    while ((r = in.read(buf)) > 0) {
                        n += r;
                        if (n > size || n > MAX_FILE) throw new PackException("Fișierul " + f.getKey() + " a fost modificat (are altă mărime decât în manifest).");
                        md.update(buf, 0, r); o.write(buf, 0, r);
                    }
                }
                if (n != size) throw new PackException("Fișierul " + f.getKey() + " a fost modificat (are altă mărime decât în manifest).");
                if (!Hashing.hex(md.digest()).equals(f.getValue()[0])) throw new PackException("Fișierul " + f.getKey() + " a fost modificat (amprenta nu se potrivește).");
            }

            // 3. every rule file must load cleanly
            List<String> problems = validateContent(dest);
            if (!problems.isEmpty()) {
                StringBuilder b = new StringBuilder("Pachetul are reguli greșite și nu se instalează:");
                for (int i = 0; i < problems.size() && i < 8; i++) b.append("\n• ").append(problems.get(i));
                throw new PackException(b.toString());
            }
            copy(new java.io.ByteArrayInputStream(manifest), new File(dest, "manifest.txt"));
            return p;
        } catch (PackException e) {
            deleteTree(dest);
            throw e;
        } catch (Exception e) {
            deleteTree(dest);
            throw new PackException("Pachetul nu a putut fi citit: " + e.getMessage());
        } finally {
            try { zip.close(); } catch (Exception ignored) {}
        }
    }

    static KnowledgePack parseManifest(String text) throws PackException {
        KnowledgePack p = new KnowledgePack();
        String format = null;
        for (String raw : text.split("\n")) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            int eq = line.indexOf('=');
            if (eq < 1) throw new PackException("Manifest invalid: " + line);
            String k = line.substring(0, eq).trim(), v = line.substring(eq + 1).trim();
            if (k.equals("format")) format = v;
            else if (k.equals("id")) p.id = v;
            else if (k.equals("version")) p.version = v;
            else if (k.equals("created")) p.created = v;
            else if (k.equals("description")) p.description = v;
            else if (k.equals("min_app")) { try { p.minApp = Integer.parseInt(v); } catch (Exception e) { throw new PackException("min_app invalid"); } }
            else if (k.equals("file")) {
                String[] f = v.split("\\s+", 3);
                if (f.length != 3 || !f[0].matches("[0-9a-f]{64}") || !f[1].matches("\\d{1,10}")) throw new PackException("Linie de fișier invalidă: " + v);
                if (!PATH.matcher(f[2]).matches()) throw new PackException("Fișier nepermis în pachet: " + f[2]);
                if (p.files.put(f[2], new String[]{f[0], f[1]}) != null) throw new PackException("Fișier repetat: " + f[2]);
            }
        }
        if (!FORMAT.equals(format)) throw new PackException("Format necunoscut (aștept " + FORMAT + ").");
        if (!p.id.matches("[a-z0-9][a-z0-9._-]{0,63}")) throw new PackException("id invalid în manifest.");
        if (!p.version.matches("\\d+(?:\\.\\d+){0,5}")) throw new PackException("Versiune invalidă (ex. 2026.12.17 sau 1.2).");
        if (p.files.isEmpty()) throw new PackException("Pachetul nu conține nimic.");
        return p;
    }

    /** Problems in the extracted rule and list files; empty when everything loads. */
    static List<String> validateContent(File dir) {
        List<String> out = new ArrayList<String>();
        File msg = new File(dir, "rules/message_rules.txt");
        if (msg.isFile()) {
            try (InputStream in = new FileInputStream(msg)) {
                // validated together with the bundled rules, so that a pack may use the bundled patterns (@ASK, @FEE…)
                MessageEngine e = new MessageEngine(baseMessageRules == null ? null : new java.io.ByteArrayInputStream(baseMessageRules), in);
                for (String x : e.errors) out.add("message_rules.txt: " + x);
            } catch (Exception e) { out.add("message_rules.txt: " + e.getMessage()); }
        }
        File yara = new File(dir, "rules/yara");
        File[] ys = yara.listFiles();
        if (ys != null) for (File y : ys) {
            try (InputStream in = new FileInputStream(y)) {
                YaraLite l = new YaraLite(in);
                for (String x : l.errors) out.add(y.getName() + ": " + x);
            } catch (Exception e) { out.add(y.getName() + ": " + e.getMessage()); }
        }
        File cr = new File(dir, "rules/content_rules.txt");
        if (cr.isFile()) {
            try { for (String line : lines(cr)) if (line.split("\\|").length < 5 && !line.matches("[A-Za-z0-9_]+\\s*\\|\\s*off")) out.add("content_rules.txt: linie invalidă „" + line + "”"); }
            catch (Exception e) { out.add("content_rules.txt: " + e.getMessage()); }
        }
        checkList(dir, "lists/hashes.txt", "[0-9a-fA-F]{64}(\\s*\\|.*)?", out);
        checkList(dir, "lists/allow_hashes.txt", "[0-9a-fA-F]{64}(\\s*\\|.*)?", out);
        checkList(dir, "lists/certs.txt", "([0-9a-fA-F:]{64,95}|[0-9a-fA-F]{40})(\\s*\\|.*)?", out);
        checkList(dir, "lists/domains.txt", "[a-z0-9.-]+\\.[a-z0-9-]{2,63}(\\s*\\|\\s*(threat|scam|adult|gambling))?", out);
        checkList(dir, "lists/allow_domains.txt", "[a-z0-9.-]+\\.[a-z0-9-]{2,63}", out);
        checkList(dir, "lists/packages.txt", "[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+(\\s*\\|.*)?", out);
        checkList(dir, "lists/allow_packages.txt", "[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+(\\s*\\|\\s*[0-9a-fA-F]{64})?", out);
        checkList(dir, "lists/known_apps.txt", "[A-Za-z][A-Za-z0-9_.]*\\|(\\?|[0-9a-f]{64}(,[0-9a-f]{64})*)\\|[^|]+\\|[a-z]+(\\|[^|]*)?", out);
        checkList(dir, "lists/code_prints.txt", "[0-9a-f]{" + CodePrint.SIZE * 8 + "}(\\s*\\|.*)?", out);
        return out;
    }

    private static void checkList(File dir, String path, String regex, List<String> out) {
        File f = new File(dir, path);
        if (!f.isFile()) return;
        Pattern p = Pattern.compile(regex, Pattern.CASE_INSENSITIVE);
        try {
            int bad = 0; String first = null;
            for (String l : lines(f)) if (!p.matcher(l).matches()) { bad++; if (first == null) first = l; }
            if (bad > 0) out.add(path + ": " + bad + " linii invalide (de ex. „" + first + "”)");
        } catch (Exception e) { out.add(path + ": " + e.getMessage()); }
    }

    /** Non-empty, non-comment lines of a UTF-8 file. */
    static List<String> lines(File f) throws Exception {
        List<String> out = new ArrayList<String>();
        try (java.io.BufferedReader r = new java.io.BufferedReader(new java.io.InputStreamReader(new FileInputStream(f), StandardCharsets.UTF_8))) {
            String l;
            while ((l = r.readLine()) != null) { l = l.trim(); if (!l.isEmpty() && !l.startsWith("#")) out.add(l); }
        }
        return out;
    }

    // ------------------------------------------------------------------ crypto helpers

    static boolean verify(byte[] spki, byte[] data, byte[] sig) {
        for (String alg : new String[]{"EC", "RSA"}) {
            try {
                PublicKey k = KeyFactory.getInstance(alg).generatePublic(new X509EncodedKeySpec(spki));
                Signature s = Signature.getInstance(alg.equals("EC") ? "SHA256withECDSA" : "SHA256withRSA");
                s.initVerify(k); s.update(data);
                return s.verify(sig);
            } catch (Exception ignored) { /* try the other algorithm */ }
        }
        return false;
    }

    /** SHA-256 of the public key, as AA:BB:… (what the user compares with the publisher's). */
    static String fingerprint(byte[] spki) {
        String h = Hashing.sha256(spki).toUpperCase(Locale.ROOT);
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < h.length(); i += 2) { if (b.length() > 0) b.append(':'); b.append(h, i, i + 2); }
        return b.toString();
    }

    static byte[] pemToDer(String pem) {
        try {
            String body = pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s+", "");
            return java.util.Base64.getDecoder().decode(body);
        } catch (Exception e) { return null; }
    }

    /** Numeric comparison of dotted versions: 2026.12.17 > 2026.12.9. */
    static int compareVersions(String a, String b) {
        String[] x = a.split("\\."), y = b.split("\\.");
        for (int i = 0; i < Math.max(x.length, y.length); i++) {
            long p = i < x.length ? parse(x[i]) : 0, q = i < y.length ? parse(y[i]) : 0;
            if (p != q) return p < q ? -1 : 1;
        }
        return 0;
    }

    private static long parse(String s) { try { return Long.parseLong(s); } catch (Exception e) { return 0; } }

    // ------------------------------------------------------------------ file helpers

    private static byte[] read(ZipFile z, String name, int max) throws Exception { return readOptional(z, name, max); }

    private static byte[] readOptional(ZipFile z, String name, int max) throws Exception {
        ZipEntry e = z.getEntry(name);
        if (e == null) return null;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (InputStream in = z.getInputStream(e)) {
            byte[] buf = new byte[8192]; int n;
            while ((n = in.read(buf)) > 0) { out.write(buf, 0, n); if (out.size() > max) throw new PackException(name + " este prea mare."); }
        }
        return out.toByteArray();
    }

    static void copy(InputStream in, File out) throws Exception {
        try (InputStream i = in; OutputStream o = new FileOutputStream(out)) {
            byte[] buf = new byte[65536]; int n;
            while ((n = i.read(buf)) > 0) o.write(buf, 0, n);
        }
    }

    static void deleteTree(File f) {
        if (f == null || !f.exists()) return;
        File[] c = f.listFiles();
        if (c != null) for (File x : c) deleteTree(x);
        f.delete();
    }

    // ------------------------------------------------------------------ installed packs on disk (active / previous)

    /**
     * Installs an extracted, verified pack: the current pack becomes the backup ("previous"), the new one becomes active.
     * Pure file operations, so rollback is tested offline.
     */
    static void promote(File root) throws PackException {
        File staging = new File(root, "staging"), active = new File(root, "active"), previous = new File(root, "previous");
        if (!staging.isDirectory()) throw new PackException("Nimic de instalat.");
        deleteTree(previous);
        if (active.exists() && !active.renameTo(previous)) throw new PackException("Nu pot face copia de siguranță a pachetului actual.");
        if (!staging.renameTo(active)) {
            if (previous.exists()) previous.renameTo(active);
            throw new PackException("Nu pot activa pachetul nou.");
        }
    }

    /** Goes back to the previous pack (the current one is removed). False when there is no backup. */
    static boolean rollback(File root) {
        File active = new File(root, "active"), previous = new File(root, "previous");
        if (!previous.isDirectory()) return false;
        File broken = new File(root, "removed");
        deleteTree(broken);
        if (active.exists() && !active.renameTo(broken)) return false;
        if (!previous.renameTo(active)) { broken.renameTo(active); return false; }
        deleteTree(broken);
        return true;
    }

    /** Manifest of an installed pack directory, or null. */
    static KnowledgePack installed(File dir) {
        File m = new File(dir, "manifest.txt");
        if (!m.isFile()) return null;
        try {
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            try (InputStream in = new FileInputStream(m)) { byte[] buf = new byte[8192]; int n; while ((n = in.read(buf)) > 0) b.write(buf, 0, n); }
            return parseManifest(new String(b.toByteArray(), StandardCharsets.UTF_8));
        } catch (Exception e) { return null; }
    }
}
