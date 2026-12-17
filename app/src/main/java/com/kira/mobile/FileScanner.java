package com.kira.mobile;

import android.content.ContentResolver;
import android.content.Context;
import android.database.Cursor;
import android.net.Uri;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Scans files in folders the user picked through the Storage Access Framework.
 * No broad storage permission is used; Android grants access only to the chosen folders.
 */
public final class FileScanner {
    public interface Listener {
        void onProgress(int scanned, String currentName);
        void onFinding(Verdict v, Uri uri);
        boolean cancelled();
    }

    public static final class Summary { public int scanned, skipped, threats, warnings; }

    private static final long MAX_HASH_BYTES = 150L * 1024 * 1024;
    private static final long MAX_APK_COPY = 200L * 1024 * 1024;
    private static final long MAX_RULE_BYTES = 8L * 1024 * 1024;
    private static final Pattern DOUBLE_EXT = Pattern.compile(
        "(?i).*\\.(pdf|jpe?g|png|gif|docx?|xlsx?|pptx?|txt|mp3|mp4|mov|zip)\\s*\\.(apk|xapk|apks|exe|scr|bat|cmd|com|js|vbs|jar|sh|dex)$");
    private static final Pattern HARMLESS_EXT = Pattern.compile(
        "(?i).*\\.(pdf|jpe?g|png|gif|webp|heic|docx?|xlsx?|pptx?|txt|mp3|m4a|wav|mp4|mov|mkv|avi)$");
    private static final Pattern SCRIPT_EXT = Pattern.compile("(?i).*\\.(html?|js|sh|svg|txt|bat|cmd|vbs|ps1|hta|xml|json)$");

    private final Context context;
    private final ContentResolver resolver;
    private final KiraDatabase db;
    private final ContentRules rules;
    private final AppScanner apps;
    /** Why the last scanDocument() returned null: "missing", "denied", "too_big", "internal:<Type>" or null. */
    volatile String lastError;
    /** Set by "Oprește scanarea": long reads stop in the middle of a file. */
    volatile boolean cancelled;
    private final StreamFeeder.Cancel cancelCheck = new StreamFeeder.Cancel() { @Override public boolean cancelled() { return cancelled; } };

    public FileScanner(Context c) {
        context = c.getApplicationContext();
        resolver = context.getContentResolver();
        db = KiraDatabase.get(context);
        rules = ContentRules.get(context);
        apps = new AppScanner(context);
    }

    public Summary scanTree(Uri treeUri, Listener l) {
        Summary s = new Summary();
        Deque<String> dirs = new ArrayDeque<String>();
        dirs.push(DocumentsContract.getTreeDocumentId(treeUri));
        while (!dirs.isEmpty()) {
            if (l.cancelled()) break;
            String dirId = dirs.pop();
            Uri children = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, dirId);
            try (Cursor c = resolver.query(children, new String[]{
                    DocumentsContract.Document.COLUMN_DOCUMENT_ID, DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                    DocumentsContract.Document.COLUMN_MIME_TYPE, DocumentsContract.Document.COLUMN_SIZE}, null, null, null)) {
                if (c == null) continue;
                while (c.moveToNext()) {
                    if (l.cancelled()) break;
                    String id = c.getString(0), name = c.getString(1), mime = c.getString(2);
                    long size = c.isNull(3) ? -1 : c.getLong(3);
                    if (DocumentsContract.Document.MIME_TYPE_DIR.equals(mime)) { dirs.push(id); continue; }
                    Uri doc = DocumentsContract.buildDocumentUriUsingTree(treeUri, id);
                    l.onProgress(s.scanned + s.skipped, name);
                    Verdict v = scanDocument(doc, name, size);
                    if (v == null) { s.skipped++; continue; }
                    s.scanned++;
                    if (v.isThreat()) s.threats++;
                    else if (v.level == Verdict.Level.INFO) s.warnings++;
                    if (v.level != Verdict.Level.CLEAN) l.onFinding(v, doc);
                }
            } catch (Exception e) {
                s.skipped++;
            }
        }
        return s;
    }

    /** Full storage scan (needs "All files access" on Android 11+, or storage permission on Android 8-10). */
    public Summary scanFileTree(File root, Listener l) {
        Summary s = new Summary();
        Deque<File> dirs = new ArrayDeque<File>();
        dirs.push(root);
        while (!dirs.isEmpty() && !l.cancelled()) {
            File[] list = dirs.pop().listFiles();
            if (list == null) continue;
            for (File f : list) {
                if (l.cancelled()) break;
                String n = f.getName();
                if (f.isDirectory()) {
                    String p = f.getPath();
                    if (!n.startsWith(".thumbnails") && !p.endsWith("/Android/data") && !p.endsWith("/Android/obb")) dirs.push(f);
                    continue;
                }
                l.onProgress(s.scanned + s.skipped, n);
                Verdict v = scanDocument(Uri.fromFile(f), n, f.length());
                if (v == null) { s.skipped++; continue; }
                v.detail = f.getParent() + "  ·  " + v.detail;
                s.scanned++;
                if (v.isThreat()) s.threats++;
                else if (v.level == Verdict.Level.INFO) s.warnings++;
                if (v.level != Verdict.Level.CLEAN) l.onFinding(v, Uri.fromFile(f));
            }
        }
        return s;
    }

    /** Scans one document. Returns null when the file was skipped (too large / unreadable). */
    public Verdict scanDocument(Uri uri, String name, long size) {
        if (name == null) name = displayName(uri);
        if (size < 0) size = querySize(uri);
        Verdict v = new Verdict();
        v.target = name;
        v.detail = humanSize(size);
        lastError = null;
        if (size > MAX_HASH_BYTES) { lastError = "too_big"; return null; }

        byte[] head = new byte[64];
        ContentRules.Matcher m = rules.newMatcher();
        boolean feedRules = size <= MAX_RULE_BYTES || SCRIPT_EXT.matcher(name).matches();
        TolerantInputStream tin = null;
        String firstFailure = null;
        // 2.1.6: two ways to open the file. Some providers fail with openInputStream but work through a file descriptor.
        for (int attempt = 0; attempt < 2 && tin == null; attempt++) {
            if (attempt == 1 && "file".equals(uri.getScheme())) break;
            InputStream raw = null;
            try {
                if (attempt == 0) raw = resolver.openInputStream(uri);
                else {
                    android.os.ParcelFileDescriptor pfd = resolver.openFileDescriptor(uri, "r");
                    if (pfd != null) raw = new android.os.ParcelFileDescriptor.AutoCloseInputStream(pfd);
                }
                if (raw == null) { if (attempt == 0) { lastError = "missing"; return null; } break; }
                TolerantInputStream t = new TolerantInputStream(raw);
                java.util.Arrays.fill(head, (byte) 0);
                m = rules.newMatcher();
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                DigestInputStream in = new DigestInputStream(t, md);
                int h = 0, n;
                while (h < head.length && (n = in.read(head, h, head.length - h)) > 0) h += n;
                if (feedRules) StreamFeeder.feed(m, new java.io.SequenceInputStream(
                    new java.io.ByteArrayInputStream(head, 0, h), in), MAX_RULE_BYTES, cancelCheck);
                else m.feed(head, h);
                byte[] sink = SINK.get();
                while (!cancelled && in.read(sink) != -1) { /* finish hashing */ }
                t.close();
                if (cancelled) { lastError = "cancelled"; return null; }
                v.sha256 = Hashing.hex(md.digest());
                tin = t;
            } catch (java.io.FileNotFoundException e) {
                closeQuietly(raw);
                // content:// links: providers use this exception for many failures, so the second way is tried too
                String code = isPermissionText(e) ? "denied" : "missing";
                if (attempt == 0 && !"file".equals(uri.getScheme())) { firstFailure = code; continue; }
                lastError = firstFailure != null && !"missing".equals(firstFailure) ? firstFailure : code; return null;
            } catch (SecurityException e) {
                closeQuietly(raw);
                lastError = "denied"; return null;
            } catch (Throwable e) {
                closeQuietly(raw);
                String m0 = String.valueOf(e.getMessage()).toLowerCase(Locale.ROOT);
                String code = m0.contains("enoent") || m0.contains("no such file") ? "missing"
                    : m0.contains("eacces") || m0.contains("permission") ? "denied" : "internal:" + TolerantInputStream.describe(e);
                if ("missing".equals(code)) { lastError = code; return null; }
                if (firstFailure == null || !firstFailure.startsWith("internal:")) firstFailure = code;
            }
        }
        if (tin == null) { lastError = firstFailure == null ? "missing" : firstFailure; return null; }
        if (tin.error() != null && !(size > 0 && tin.count() >= size)) {
            // the provider reported an error after sending data: analyse what arrived, say that it may be partial
            v.limited = true;
            v.add(Verdict.Level.INFO, 0, "Aplicația care oferă fișierul a raportat o eroare după " + humanSize(tin.count())
                + (size > 0 ? " din " + humanSize(size) : "") + " (" + TolerantInputStream.describe(tin.error())
                + "). Kira a analizat ce s-a putut citi.");
            if (size > 0 && tin.count() < size) v.sha256 = null;   // the fingerprint of a partial file means nothing
        }
        try { analyzeContent(uri, name, size, head, m, v); }
        catch (Throwable e) {
            v.limited = true;
            v.add(Verdict.Level.ERROR, 0, "Analiza nu s-a terminat (eroare internă: " + e.getClass().getSimpleName() + "). Amprenta SHA-256 a fost totuși verificată.");
        }
        return v;
    }

    private static void closeQuietly(InputStream in) { if (in != null) try { in.close(); } catch (Throwable ignored) {} }

    private static boolean isPermissionText(Throwable e) {
        String m = String.valueOf(e.getMessage()).toLowerCase(Locale.ROOT);
        return m.contains("permission") || m.contains("eacces") || m.contains("denied");
    }

    private static final ThreadLocal<byte[]> SINK = new ThreadLocal<byte[]>() {
        @Override protected byte[] initialValue() { return new byte[65536]; }
    };

    /** Romanian text for {@link #lastError}. */
    static String errorText(String code) {
        if (code == null) return "Fișierul nu a putut fi citit.";
        if ("missing".equals(code)) return "Fișierul nu mai există: a fost șters sau mutat (de exemplu de aplicația de securitate a telefonului) înainte ca Kira să-l citească.";
        if ("denied".equals(code)) return "Android a refuzat accesul la fișier. Deschide-l din nou din „Scanează un fișier” sau permite „Acces la toate fișierele”.";
        if ("too_big".equals(code)) return "Fișierul este mai mare de 150 MB; Kira nu îl verifică întreg.";
        if ("cancelled".equals(code)) return "Scanarea a fost oprită.";
        return "Android nu a dat fișierul la citit (" + code.replace("internal:", "") + "). Se întâmplă când aplicația din care l-ai ales "
            + "(Download, Fișiere, Drive, o aplicație de securitate) blochează sau întrerupe citirea. Încearcă: 1) alege fișierul din alt loc "
            + "(ex. „Fișiere” › Download); 2) permite „Acces la toate fișierele” din ecranul Fișiere, ca Kira să-l citească direct de pe disc.";
    }

    /**
     * When the picker's link does not work: finds the same file directly on the internal storage.
     * Only possible with "access to all files". Returns null when the file cannot be found.
     */
    File resolveFile(Uri uri) {
        try {
            if ("file".equals(uri.getScheme())) { File f = new File(uri.getPath()); return f.isFile() ? f : null; }
            if (DocumentsContract.isDocumentUri(context, uri)) {
                String id = DocumentsContract.getDocumentId(uri);
                if (id.startsWith("raw:")) { File f = new File(id.substring(4)); if (f.isFile()) return f; }
                int colon = id.indexOf(':');
                if (colon > 0) {
                    String type = id.substring(0, colon), rest = id.substring(colon + 1);
                    if ("primary".equalsIgnoreCase(type)) { File f = new File(android.os.Environment.getExternalStorageDirectory(), rest); if (f.isFile()) return f; }
                    Uri media = null;
                    if (type.startsWith("msf") || "msd".equals(type)) media = android.provider.MediaStore.Files.getContentUri("external");
                    else if ("image".equals(type)) media = android.provider.MediaStore.Images.Media.EXTERNAL_CONTENT_URI;
                    else if ("video".equals(type)) media = android.provider.MediaStore.Video.Media.EXTERNAL_CONTENT_URI;
                    else if ("audio".equals(type)) media = android.provider.MediaStore.Audio.Media.EXTERNAL_CONTENT_URI;
                    if (media != null && rest.matches("\\d+")) { File f = mediaPath(android.content.ContentUris.withAppendedId(media, Long.parseLong(rest))); if (f != null) return f; }
                } else if (id.matches("\\d+")) {
                    File f = mediaPath(android.content.ContentUris.withAppendedId(android.provider.MediaStore.Files.getContentUri("external"), Long.parseLong(id)));
                    if (f != null) return f;
                }
            }
            File f = mediaPath(uri);
            if (f != null) return f;
            String name = displayName(uri);
            if (name != null) {
                File d = new File(android.os.Environment.getExternalStoragePublicDirectory(android.os.Environment.DIRECTORY_DOWNLOADS), name);
                if (d.isFile()) return d;
            }
        } catch (Throwable ignored) {}
        return null;
    }

    @SuppressWarnings("deprecation")
    private File mediaPath(Uri uri) {
        try (Cursor c = resolver.query(uri, new String[]{android.provider.MediaStore.MediaColumns.DATA}, null, null, null)) {
            if (c != null && c.moveToFirst() && !c.isNull(0)) { File f = new File(c.getString(0)); if (f.isFile()) return f; }
        } catch (Throwable ignored) {}
        return null;
    }

    private void analyzeContent(Uri uri, String name, long size, byte[] head, ContentRules.Matcher m, Verdict v) throws Exception {

        String known = v.sha256 == null ? null : db.findHash(v.sha256);
        if (known != null) { v.add(Verdict.Level.MALWARE, 100, "Fișier identic cu un malware cunoscut: " + known); v.src(KiraDatabase.sourceName(db.hashSource(v.sha256))); }

        boolean isZip = head[0] == 'P' && head[1] == 'K' && head[2] == 3 && head[3] == 4;
        boolean isElf = head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' && head[3] == 'F';
        boolean isDex = head[0] == 'd' && head[1] == 'e' && head[2] == 'x' && head[3] == '\n';
        String lower = name.toLowerCase(Locale.ROOT);
        boolean apkName = lower.endsWith(".apk") || lower.endsWith(".apks") || lower.endsWith(".xapk");

        if (DOUBLE_EXT.matcher(name).matches()) {
            v.add(Verdict.Level.SUSPICIOUS, 50, "Extensie dublă: fișierul se dă drept document/imagine, dar este un program.");
            v.src(Verdict.SRC_HEURISTIC);
        }
        if ((isElf || isDex || (isZip && apkName)) && HARMLESS_EXT.matcher(name).matches())
            { v.add(Verdict.Level.SUSPICIOUS, 50, "Fișier deghizat: are extensie de document/media, dar conține cod executabil."); v.src(Verdict.SRC_HEURISTIC); }
        if (isElf) v.add(Verdict.Level.INFO, 10, "Program executabil Linux/Android (ELF) găsit în stocare.");
        if (isDex) v.add(Verdict.Level.INFO, 10, "Cod Android (DEX) separat găsit în stocare.");

        for (ContentRules.Rule r : m.matches()) {
            if ("apk".equals(r.scope)) continue;
            if ("malware".equals(r.severity)) { v.add(Verdict.Level.MALWARE, 90, r.description); v.src(Verdict.SRC_RULES); }
            else if ("suspicious".equals(r.severity)) { v.add(Verdict.Level.SUSPICIOUS, 35, r.description); v.src(Verdict.SRC_RULES); }
        }

        boolean zipName = lower.matches(".*\\.(zip|jar|xapk|apks|apkm)$");
        if (isZip && !apkName && !looksLikeApk(uri) && zipName) {
            try (InputStream in = resolver.openInputStream(uri)) {
                if (in != null) scanZip(in, name, size, 0, v, new long[]{0, 0});
            } catch (Exception e) { v.limited = true; }
        }
        if (isZip && (apkName || looksLikeApk(uri)) && size <= MAX_APK_COPY) {
            File tmp = null;
            try {
                tmp = copyToCache(uri);
                Verdict inner = apps.scanArchive(tmp, name);
                v.detail = inner.detail + "  ·  " + v.detail;
                v.capabilities = inner.capabilities;
                v.limited |= inner.limited;
                for (String r : inner.reasons) v.add(inner.level, 0, r);
                v.sources.addAll(inner.sources);
                v.raise(inner.level);
                v.riskScore = Math.max(v.riskScore, inner.riskScore);
            } catch (Exception e) {
                v.limited = true;
            } finally {
                if (tmp != null) tmp.delete();
            }
        }
    }

    // ------------------------------------------------------------------ archives

    private static final int MAX_ZIP_DEPTH = 3, MAX_ZIP_ENTRIES = 5000;
    private static final long MAX_ZIP_TOTAL = 300L * 1024 * 1024, MAX_ZIP_ENTRY = 100L * 1024 * 1024;
    private static final Pattern RISKY_IN_ARCHIVE = Pattern.compile("(?i).*\\.(apk|xapk|exe|scr|bat|cmd|com|js|vbs|jar|hta|lnk|ps1|msi|dex|sh)$");

    /**
     * Walks a ZIP without extracting it to storage. Limits protect against zip bombs:
     * depth 3, 5000 entries, 300 MB uncompressed in total, 100 MB per entry, compression ratio checks.
     * state[0] = bytes expanded so far, state[1] = entries seen.
     */
    private void scanZip(InputStream raw, String archiveName, long archiveSize, int depth, Verdict v, long[] state) throws Exception {
        java.util.zip.ZipInputStream zin = new java.util.zip.ZipInputStream(raw);
        java.util.zip.ZipEntry e;
        byte[] buf = new byte[65536];
        while ((e = zin.getNextEntry()) != null) {
            if (++state[1] > MAX_ZIP_ENTRIES) { v.add(Verdict.Level.INFO, 10, "Arhivă cu foarte multe fișiere: verificată parțial."); v.limited = true; return; }
            if (e.isDirectory()) continue;
            String en = e.getName();
            String shortName = en.substring(en.lastIndexOf('/') + 1);
            String where = archiveName + " › " + en;
            if (en.contains("../") || en.startsWith("/")) v.add(Verdict.Level.SUSPICIOUS, 40, "Arhivă care încearcă să scrie în afara folderului (" + abbreviate(en) + ").");
            if (DOUBLE_EXT.matcher(shortName).matches()) v.add(Verdict.Level.SUSPICIOUS, 50, "În arhivă: fișier cu extensie dublă „" + shortName + "”.");
            boolean nestedZip = shortName.toLowerCase(Locale.ROOT).matches(".*\\.(zip|jar|apk|xapk|apks)$");
            boolean apk = shortName.toLowerCase(Locale.ROOT).endsWith(".apk");
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            ContentRules.Matcher m = rules.newMatcher();
            File tmp = null; OutputStream tmpOut = null;
            if (nestedZip && depth < MAX_ZIP_DEPTH) {
                File dir = new File(context.getCacheDir(), "scan"); dir.mkdirs();
                tmp = File.createTempFile("zip_", ".bin", dir);
                tmpOut = new FileOutputStream(tmp);
            }
            long n = 0; int r; long ruleFed = 0;
            m.reset();
            try {
                while ((r = zin.read(buf)) > 0) {
                    n += r; state[0] += r;
                    if (n > MAX_ZIP_ENTRY || state[0] > MAX_ZIP_TOTAL) {
                        long ratio = archiveSize > 0 ? state[0] / Math.max(1, archiveSize) : 0;
                        if (ratio > 100) v.add(Verdict.Level.SUSPICIOUS, 60, "Posibilă „bombă ZIP”: se dezarhivează de peste " + ratio + " de ori mai mare decât arhiva.");
                        else v.add(Verdict.Level.INFO, 5, "Arhivă foarte mare: verificată parțial.");
                        v.limited = true;
                        return;
                    }
                    md.update(buf, 0, r);
                    if (tmpOut != null) tmpOut.write(buf, 0, r);
                    if (ruleFed < MAX_RULE_BYTES) { m.feed(buf, r); ruleFed += r; }
                    if (cancelled) { v.limited = true; return; }
                }
            } finally { if (tmpOut != null) tmpOut.close(); }
            String sha = Hashing.hex(md.digest());
            String known = db.findHash(sha);
            if (known != null) { v.add(Verdict.Level.MALWARE, 100, "În arhivă: „" + abbreviate(en) + "” este malware cunoscut: " + known); v.src(KiraDatabase.sourceName(db.hashSource(sha))); }
            for (ContentRules.Rule rule : m.matches()) {
                if ("apk".equals(rule.scope)) continue;
                if ("malware".equals(rule.severity)) { v.add(Verdict.Level.MALWARE, 90, "În arhivă („" + abbreviate(en) + "”): " + rule.description); v.src(Verdict.SRC_RULES); }
                else if ("suspicious".equals(rule.severity)) { v.add(Verdict.Level.SUSPICIOUS, 35, "În arhivă („" + abbreviate(en) + "”): " + rule.description); v.src(Verdict.SRC_RULES); }
            }
            if (RISKY_IN_ARCHIVE.matcher(shortName).matches() && !apk)
                v.add(Verdict.Level.INFO, 10, "Arhiva conține un program/script: " + abbreviate(en) + ".");
            if (tmp != null) {
                try {
                    if (apk) {
                        Verdict inner = apps.scanArchive(tmp, shortName);
                        if (inner.level != Verdict.Level.CLEAN) {
                            for (String reason : inner.reasons) v.add(inner.level, 0, "În " + shortName + ": " + reason);
                            v.sources.addAll(inner.sources);
                            v.riskScore = Math.max(v.riskScore, inner.riskScore);
                        } else v.add(Verdict.Level.INFO, 5, "Arhiva conține aplicația " + inner.target + " (fără probleme găsite).");
                        if (inner.capabilities != null && v.capabilities == null) v.capabilities = inner.capabilities;
                    } else {
                        try (InputStream nested = new java.io.FileInputStream(tmp)) { scanZip(nested, where, tmp.length(), depth + 1, v, state); }
                    }
                } finally { tmp.delete(); }
            }
        }
    }

    private static String abbreviate(String s) { return s.length() <= 60 ? s : "…" + s.substring(s.length() - 59); }

    private boolean looksLikeApk(Uri uri) {
        String type = resolver.getType(uri);
        return "application/vnd.android.package-archive".equals(type);
    }

    private File copyToCache(Uri uri) throws Exception {
        File dir = new File(context.getCacheDir(), "scan");
        dir.mkdirs();
        File tmp = File.createTempFile("scan_", ".apk", dir);
        try (InputStream in = resolver.openInputStream(uri); OutputStream out = new FileOutputStream(tmp)) {
            if (in == null) throw new IllegalStateException("cannot open");
            byte[] buf = new byte[65536]; int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        }
        return tmp;
    }

    public String displayName(Uri uri) {
        try (Cursor c = resolver.query(uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst() && !c.isNull(0)) return c.getString(0);
        } catch (Exception ignored) {}
        String p = uri.getLastPathSegment();
        return p == null ? "fișier" : p;
    }

    private long querySize(Uri uri) {
        try (Cursor c = resolver.query(uri, new String[]{OpenableColumns.SIZE}, null, null, null)) {
            if (c != null && c.moveToFirst() && !c.isNull(0)) return c.getLong(0);
        } catch (Exception ignored) {}
        return 0;
    }

    static String humanSize(long b) {
        if (b < 1024) return b + " B";
        if (b < 1024 * 1024) return String.format(Locale.ROOT, "%.1f KB", b / 1024.0);
        return String.format(Locale.ROOT, "%.1f MB", b / (1024.0 * 1024));
    }
}
