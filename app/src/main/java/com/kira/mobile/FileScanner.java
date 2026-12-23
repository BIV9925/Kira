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

    public static final class Summary {
        public int scanned, skipped, threats, warnings, incomplete;
        /** 2.4.0: why files were skipped (code -> count), so the report can explain every one. */
        public final java.util.LinkedHashMap<String, Integer> skipReasons = new java.util.LinkedHashMap<String, Integer>();
        void skip(String code) {
            skipped++;
            String k = code == null ? "unknown" : code.startsWith("internal:") ? "internal" : code;
            Integer n = skipReasons.get(k); skipReasons.put(k, n == null ? 1 : n + 1);
        }
        /** USB: files that vanished because the stick was pulled out are counted as "removed", not "missing". */
        void markRemoved() {
            Integer m = skipReasons.remove("missing"), d = skipReasons.remove("folder");
            int n = (m == null ? 0 : m) + (d == null ? 0 : d);
            if (n > 0) skipReasons.put("removed", n);
            incomplete++;
        }

        /** "3 prea mari (peste 4 GB), 1 acces refuzat" */
        public String skipText() {
            StringBuilder b = new StringBuilder();
            for (java.util.Map.Entry<String, Integer> e : skipReasons.entrySet()) {
                if (b.length() > 0) b.append(", ");
                b.append(e.getValue()).append(' ').append(skipLabel(e.getKey()));
            }
            return b.toString();
        }
    }

    static String skipLabel(String code) {
        if ("too_big".equals(code)) return "prea mari (peste 4 GB, nu au fost verificate)";
        if ("denied".equals(code)) return "cu acces refuzat de Android";
        if ("missing".equals(code)) return "dispărute în timpul scanării";
        if ("cancelled".equals(code)) return "neverificate (scanare oprită)";
        if ("removed".equals(code)) return "neverificate (mediul a fost deconectat)";
        if ("deep".equals(code)) return "foldere prea adânci";
        if ("many".equals(code)) return "limita de un milion de fișiere a fost atinsă, restul nu a fost verificat";
        if ("folder".equals(code)) return "foldere care nu au putut fi deschise";
        return "care nu au putut fi citite";
    }

    /** 2.6.1: was 150 MB. Hashing only streams (no memory), so big files are read whole; the rules read a sample. */
    private static final long MAX_HASH_BYTES = 4L * 1024 * 1024 * 1024;
    private static final long MAX_APK_COPY = 200L * 1024 * 1024, MAX_ARCHIVE_COPY = 300L * 1024 * 1024;
    private static final long MAX_RULE_BYTES = 8L * 1024 * 1024;
    private static final Pattern HARMLESS_EXT = Pattern.compile(
        "(?i).*\\.(pdf|jpe?g|png|gif|webp|heic|docx?|xlsx?|pptx?|txt|mp3|m4a|wav|mp4|mov|mkv|avi)$");
    private static final Pattern SCRIPT_EXT = Pattern.compile("(?i).*\\.(html?|js|sh|svg|txt|bat|cmd|vbs|ps1|hta|xml|json)$");

    private final Context context;
    private final ContentResolver resolver;
    private final KiraDatabase db;
    private final ContentRules rules;
    private final AppScanner apps;
    private final YaraLite yara;
    private final ContentAnalyzer analyzer;
    /** Why the last scanDocument() returned null: "missing", "denied", "too_big", "internal:<Type>" or null. */
    volatile String lastError;
    /** 3.0.0 "Scanare completă", for one file: the content rules read all of it, not a sample. */
    boolean deep;
    /** 3.0.0: the result says that only a part was read by the rules, so "Scanare completă" makes sense. */
    boolean sampledOnly;
    /** Bytes read so far, for the progress text of one big file. */
    volatile long readSoFar;
    /** Set by "Oprește scanarea": long reads stop in the middle of a file. */
    volatile boolean cancelled;
    private final StreamFeeder.Cancel cancelCheck = new StreamFeeder.Cancel() { @Override public boolean cancelled() { return cancelled; } };

    public FileScanner(Context c) {
        context = c.getApplicationContext();
        resolver = context.getContentResolver();
        db = KiraDatabase.get(context);
        rules = ContentRules.get(context);
        apps = new AppScanner(context);
        apps.withTrackers = true;   // 2.6.0: an APK file is checked one at a time: also look for trackers
        yara = ContentRules.yara(context);
        analyzer = new ContentAnalyzer(rules, yara, new ContentAnalyzer.Hooks() {
            @Override public String knownHash(String sha) {
                String h = db.findHash(sha);
                if (h != null) return h;
                SystemDefense.Ioc i = SystemDefense.get(context).hash(sha);   // 2.7.0 public indicators (GhostBroker & co.)
                return i == null ? null : i.family;
            }
            @Override public String hashSource(String sha) {
                if (db.findHash(sha) == null) { SystemDefense.Ioc i = SystemDefense.get(context).hash(sha); if (i != null) return i.source; }
                return KiraDatabase.sourceName(db.hashSource(sha));
            }
            @Override public boolean allowedHash(String sha) { return KnowledgePacks.allowedHash(context, sha); }
            @Override public Verdict scanApk(File apk, String n) { return apps.scanArchive(apk, n); }
            @Override public File tempDir() { return new File(context.getCacheDir(), "scan"); }
            @Override public boolean cancelled() { return cancelled; }
            @Override public Verdict link(String url) { return links().analyze(url, false); }
        });
    }

    private LinkAnalyzer links;
    private synchronized LinkAnalyzer links() { if (links == null) links = new LinkAnalyzer(context); return links; }

    /** 3.0.0: far above any real phone; they only stop a folder structure made to never end. */
    private static final int MAX_DEPTH = 60, MAX_ENTRIES = 1000000;

    public Summary scanTree(Uri treeUri, Listener l) {
        Summary s = new Summary();
        Deque<Object[]> dirs = new ArrayDeque<Object[]>();         // {folder, depth}
        java.util.Set<String> been = new java.util.HashSet<String>();
        dirs.push(new Object[]{DocumentsContract.getTreeDocumentId(treeUri), 0});
        while (!dirs.isEmpty()) {
            if (l.cancelled()) break;
            Object[] at = dirs.pop();
            String dirId = (String) at[0]; int depth = (Integer) at[1];
            if (!been.add(dirId)) continue;                          // 3.0.0: a folder that contains itself is read once
            Uri children = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, dirId);
            try (Cursor c = resolver.query(children, new String[]{
                    DocumentsContract.Document.COLUMN_DOCUMENT_ID, DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                    DocumentsContract.Document.COLUMN_MIME_TYPE, DocumentsContract.Document.COLUMN_SIZE}, null, null, null)) {
                if (c == null) continue;
                while (c.moveToNext()) {
                    if (l.cancelled()) break;
                    String id = c.getString(0), name = c.getString(1), mime = c.getString(2);
                    long size = c.isNull(3) ? -1 : c.getLong(3);
                    if (DocumentsContract.Document.MIME_TYPE_DIR.equals(mime)) { if (depth >= MAX_DEPTH) s.skip("deep"); else dirs.push(new Object[]{id, depth + 1}); continue; }
                    if (s.scanned + s.skipped >= MAX_ENTRIES) { s.skip("many"); s.incomplete++; return s; }
                    Uri doc = DocumentsContract.buildDocumentUriUsingTree(treeUri, id);
                    l.onProgress(s.scanned + s.skipped, name);
                    Verdict v = scanDocument(doc, name, size);
                    if (v == null) { s.skip(lastError); continue; }
                    count(s, v);
                    if (v.level != Verdict.Level.CLEAN) l.onFinding(v, doc);
                }
            } catch (Exception e) {
                s.skip("folder");
            }
        }
        return s;
    }

    private static void count(Summary s, Verdict v) {
        s.scanned++;
        if (v.isThreat()) s.threats++;
        else if (v.level == Verdict.Level.ERROR || v.limited || v.status != Verdict.Status.FULL) s.incomplete++;
        else if (v.level == Verdict.Level.INFO) s.warnings++;
    }

    /** Full storage scan (needs "All files access" on Android 11+, or storage permission on Android 8-10). */
    public Summary scanFileTree(File root, Listener l) {
        Summary s = new Summary();
        Deque<Object[]> dirs = new ArrayDeque<Object[]>();         // {folder, depth}
        java.util.Set<String> been = new java.util.HashSet<String>();
        dirs.push(new Object[]{root, 0});
        while (!dirs.isEmpty() && !l.cancelled()) {
            Object[] at = dirs.pop();
            File dir = (File) at[0]; int depth = (Integer) at[1];
            String real;
            try { real = dir.getCanonicalPath(); } catch (java.io.IOException e) { real = dir.getAbsolutePath(); }
            if (!been.add(real)) continue;                           // 3.0.0: links between folders cannot make the scan go round
            File[] list = dir.listFiles();
            if (list == null) continue;
            for (File f : list) {
                if (l.cancelled()) break;
                String n = f.getName();
                if (f.isDirectory()) {
                    String p = f.getPath();
                    if (!n.startsWith(".thumbnails") && !p.endsWith("/Android/data") && !p.endsWith("/Android/obb")) {
                        if (depth >= MAX_DEPTH) s.skip("deep"); else dirs.push(new Object[]{f, depth + 1});
                    }
                    continue;
                }
                if (s.scanned + s.skipped >= MAX_ENTRIES) { s.skip("many"); s.incomplete++; return s; }
                l.onProgress(s.scanned + s.skipped, n);
                Verdict v = scanDocument(Uri.fromFile(f), n, f.length());
                if (v == null) { s.skip(lastError); continue; }
                v.detail = f.getParent() + "  ·  " + v.detail;
                count(s, v);
                if (v.level != Verdict.Level.CLEAN) l.onFinding(v, Uri.fromFile(f));
            }
        }
        return s;
    }

    /** Scans one document. Returns null when the file was skipped (too large / unreadable). */
    public Verdict scanDocument(Uri uri, String name, long size) {
        if (name == null) name = displayName(uri);
        if (size <= 0) size = querySize(uri);
        sampledOnly = false; readSoFar = 0;
        Verdict v = new Verdict();
        v.target = name;
        v.detail = humanSize(size);
        lastError = null;
        if (size > MAX_HASH_BYTES) { lastError = "too_big"; return null; }

        byte[] head = new byte[ContentAnalyzer.HEAD];
        int headLen = 0;
        ContentRules.Matcher m = rules.newMatcher();
        YaraLite.Scanner ys = yara.newScanner();
        TolerantInputStream tin = null;
        String firstFailure = null;
        long sampled = 0;
        SafeCopy.Capped cap = null;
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
                TolerantInputStream t = new TolerantInputStream(raw) {
                    @Override public int read(byte[] b, int off, int len) throws java.io.IOException { int n = super.read(b, off, len); readSoFar = count(); return n; }
                };
                cap = new SafeCopy.Capped(t, MAX_HASH_BYTES);           // 3.0.0: counts what really arrives, not the size the file claims
                java.util.Arrays.fill(head, (byte) 0);
                m = rules.newMatcher();
                ys = yara.newScanner();
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                DigestInputStream in = new DigestInputStream(cap, md);
                int h = 0, n;
                while (h < head.length && (n = in.read(head, h, head.length - h)) > 0) h += n;
                headLen = h;
                if (deep || size <= MAX_RULE_BYTES) StreamFeeder.feed(m, ys, new java.io.SequenceInputStream(
                    new java.io.ByteArrayInputStream(head, 0, h), in), deep ? Long.MAX_VALUE : MAX_RULE_BYTES, cancelCheck);
                else {
                    // 2.6.1 (Kyoto): big files are no longer checked only at the start: the rules read the start, the end
                    // and 1 MB pieces from all over the file, at least a quarter of it; the fingerprint covers every byte.
                    long[][] plan = StreamFeeder.plan(size, new java.util.Random());
                    m.reset(); m.feed(head, h); ys.feed(head, h);
                    sampled = h + StreamFeeder.feedSampled(m, ys, in, h, trimHead(plan, h), cancelCheck);
                }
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
            v.incomplete(Verdict.Status.PARTIAL, "Aplicația care oferă fișierul a raportat o eroare după " + humanSize(tin.count())
                + (size > 0 ? " din " + humanSize(size) : "") + " (" + TolerantInputStream.describe(tin.error())
                + "). Kira a analizat ce s-a putut citi.");
            if (size > 0 && tin.count() < size) v.sha256 = null;   // the fingerprint of a partial file means nothing
        }
        long real = tin.count();
        if (cap != null && cap.cut) {
            v.sha256 = null;
            v.incomplete(Verdict.Status.PARTIAL, "Fișierul are mai mult de 4 GB, deși aplicația care îl oferă nu a spus asta. Kira a citit doar primii 4 GB, iar amprenta lui nu a putut fi verificată.");
        }
        if (!deep && real > MAX_RULE_BYTES && size <= MAX_RULE_BYTES) {
            // the size was unknown or wrong, so no sample could be planned
            sampledOnly = true;
            v.incomplete(Verdict.Status.PARTIAL, "Verificat parțial: mărimea fișierului nu a fost cunoscută de la început, iar regulile de conținut au citit doar primii 8 MB din "
                + humanSize(real) + "." + (v.sha256 == null ? "" : " Amprenta SHA-256 a verificat tot fișierul."));
        }
        if (size <= 0 && real > 0) { size = real; v.detail = humanSize(real); }
        if (deep && !v.limited) v.add(Verdict.Level.CLEAN, 0, "Scanare completă: regulile de conținut au citit tot fișierul (" + humanSize(real) + ").");
        if (size > MAX_RULE_BYTES && sampled > 0) sampledOnly = true;
        if (size > MAX_RULE_BYTES && sampled > 0 && !v.limited)
            v.add(Verdict.Level.CLEAN, 0, "Fișier mare: amprenta SHA-256 a verificat tot fișierul, iar regulile de conținut au citit "
                + humanSize(sampled) + " din " + humanSize(size) + " (" + Math.round(100.0 * sampled / size) + "%): începutul, sfârșitul și bucăți luate la întâmplare din tot fișierul.");
        try { analyzeContent(uri, name, size, head, headLen, m, ys, v); }
        catch (Throwable e) {
            v.incomplete(Verdict.Status.PARTIAL, "Analiza nu s-a terminat (eroare internă: " + e.getClass().getSimpleName() + "). Amprenta SHA-256 a fost totuși verificată.");
        }
        return v;
    }

    /** The header (first h bytes) is already given to the rules: the plan continues after it. */
    private static long[][] trimHead(long[][] plan, long h) {
        java.util.List<long[]> out = new java.util.ArrayList<long[]>();
        for (long[] r : plan) { long a = Math.max(r[0], h); if (r[1] > a) out.add(new long[]{a, r[1]}); }
        return out.toArray(new long[0][]);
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
        if ("too_big".equals(code)) return "Fișierul este mai mare de 4 GB; Kira nu îl verifică.";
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

    private void analyzeContent(Uri uri, String name, long size, byte[] head, int headLen, ContentRules.Matcher m, YaraLite.Scanner ys, Verdict v) throws Exception {
        if (v.sha256 != null && KnowledgePacks.allowedHash(context, v.sha256)) {
            v.add(Verdict.Level.CLEAN, 0, "Fișier marcat ca sigur de pachetul de cunoștințe Kira (excepție anti-fals-pozitiv).");
            return;
        }
        String known = v.sha256 == null ? null : db.findHash(v.sha256);
        if (known != null) {
            v.add(Verdict.Level.MALWARE, 100, "Fișier identic cu un malware cunoscut: " + known);
            v.confirmed = true;
            v.src(KiraDatabase.sourceName(db.hashSource(v.sha256)));
        }
        SystemDefense.Ioc ioc = known != null || v.sha256 == null ? null : SystemDefense.get(context).hash(v.sha256);
        if (ioc != null) { v.add(Verdict.Level.MALWARE, 100, "Fișier identic cu un malware cunoscut: " + ioc.text()); v.confirmed = true; v.src(ioc.source); }

        boolean isZip = headLen >= 4 && head[0] == 'P' && head[1] == 'K' && head[2] == 3 && head[3] == 4;
        boolean isElf = headLen >= 4 && head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' && head[3] == 'F';
        boolean isDex = headLen >= 4 && head[0] == 'd' && head[1] == 'e' && head[2] == 'x' && head[3] == '\n';
        boolean isPe = headLen >= 2 && head[0] == 'M' && head[1] == 'Z';
        String lower = name.toLowerCase(Locale.ROOT);
        boolean apkName = lower.endsWith(".apk") || lower.endsWith(".apks") || lower.endsWith(".xapk");
        ContentAnalyzer.Kind kind = ContentAnalyzer.kind(name, head, headLen);

        if (ContentAnalyzer.DOUBLE_EXT.matcher(name).matches()) {
            v.add(Verdict.Level.SUSPICIOUS, 50, "Extensie dublă: fișierul se dă drept document/imagine, dar este un program.");
            v.src(Verdict.SRC_HEURISTIC);
        }
        if ((isElf || isDex || isPe || (isZip && apkName)) && HARMLESS_EXT.matcher(name).matches())
            { v.add(Verdict.Level.SUSPICIOUS, 50, "Fișier deghizat: are extensie de document/media, dar conține cod executabil."); v.src(Verdict.SRC_HEURISTIC); }
        FileClues.Finding trick = FileClues.name(name);
        if (trick != null) { v.add(trick.level, trick.points, trick.text); v.src(Verdict.SRC_HEURISTIC); }
        if (isPe) v.add(Verdict.Level.INFO, 10, "Program pentru Windows. Pe telefon nu pornește, dar pe calculator deschide-l doar dacă știi de unde vine.");
        if (isElf) v.add(Verdict.Level.INFO, 10, "Program executabil Linux/Android (ELF) găsit în stocare.");
        if (isDex) v.add(Verdict.Level.INFO, 10, "Cod Android (DEX) separat găsit în stocare.");

        analyzer.applyMatches(m.matches(), ys.matches(size, head, headLen), kind, null, head, headLen, size, v);

        if (FileClues.wants(name, head, headLen)) try (InputStream in = resolver.openInputStream(uri)) {
            byte[] data = in == null ? new byte[0] : readStart(in, FileClues.MAX_BYTES);
            analyzer.applyClues(name, data, data.length, null, v);
        } catch (java.io.IOException e) { v.incomplete(Verdict.Status.PARTIAL, "Linkurile din fișier nu au putut fi verificate (fișierul nu a mai putut fi citit)."); }

        String openable = ContentAnalyzer.openableArchive(head, headLen);
        if (openable != null) scanArchive(uri, openable, name, size, v);
        String fmt = ContentAnalyzer.unsupportedArchive(head, headLen);
        if (fmt != null) v.incomplete(Verdict.Status.PARTIAL, "Arhivă " + fmt + ": Kira nu poate deschide acest format, așa că fișierele din interior NU au fost verificate (doar amprenta arhivei).");

        boolean zipName = lower.matches(".*\\.(zip|jar|aar|xapk|apks|apkm)$");
        boolean office = lower.matches(".*\\.(docx|docm|xlsx|xlsm|pptx|pptm|odt|ods|odp)$");
        // 2.9.0: every ZIP is opened, whatever its name says (an archive renamed "poza.txt" was only called "format ZIP")
        if (isZip && !apkName && !looksLikeApk(uri)) {
            if (!zipName && !office && HARMLESS_EXT.matcher(name).matches())
                v.add(Verdict.Level.INFO, 15, "Fișierul este de fapt o arhivă ZIP, nu " + (lower.endsWith(".txt") ? "un text" : "ce spune numele") + ". Kira a verificat fișierele din ea.");
            try (InputStream in = resolver.openInputStream(uri)) {
                if (in != null) analyzer.scanZip(in, name, size, 0, v, new ContentAnalyzer.ZipState(), office);
            } catch (Exception e) { v.incomplete(Verdict.Status.PARTIAL, "Arhiva nu a putut fi redeschisă pentru verificarea fișierelor din ea."); }
        }
        if (isZip && (apkName || looksLikeApk(uri))) {
            if (size > MAX_APK_COPY) { v.incomplete(Verdict.Status.PARTIAL, "Aplicație foarte mare (peste 200 MB): s-a verificat doar amprenta."); return; }
            File tmp = null;
            try {
                tmp = copyToCache(uri);
                Verdict inner = apps.scanArchive(tmp, name);
                v.detail = inner.detail + "  ·  " + v.detail;
                v.capabilities = inner.capabilities;
                v.limited |= inner.limited;
                if (inner.status.ordinal() > v.status.ordinal()) v.status = inner.status;
                for (String r : inner.reasons) v.add(inner.level, 0, r);
                v.sources.addAll(inner.sources);
                v.raise(inner.level);
                v.confirmed |= inner.confirmed;
                if (inner.category != null && v.category == null) v.category = inner.category;
                v.riskScore = Math.max(v.riskScore, inner.riskScore);
            } catch (Exception e) {
                v.incomplete(Verdict.Status.PARTIAL, "Aplicația nu a putut fi copiată pentru analiză (" + e.getClass().getSimpleName() + ").");
            } finally {
                if (tmp != null) tmp.delete();
            }
        }
    }

    /** 2.8.0: 7z and RAR need to jump around in the file, so content Uris are first copied to Kira's cache. */
    private void scanArchive(Uri uri, String format, String name, long size, Verdict v) {
        File f = "file".equals(uri.getScheme()) && uri.getPath() != null ? new File(uri.getPath()) : null, tmp = null;
        try {
            if (f == null || !f.canRead()) {
                if (size > MAX_ARCHIVE_COPY) { v.incomplete(Verdict.Status.PARTIAL, "Arhivă foarte mare (peste " + (MAX_ARCHIVE_COPY >> 20) + " MB): fișierele din ea nu au fost verificate, doar amprenta arhivei."); return; }
                f = tmp = copyToCache(uri);
            }
            analyzer.scanArchive(f, format, name, v, new ContentAnalyzer.ZipState());
        } catch (Exception e) {
            v.incomplete(Verdict.Status.PARTIAL, "Arhiva nu a putut fi copiată pentru verificarea fișierelor din ea (spațiu liber insuficient?).");
        } finally { if (tmp != null) tmp.delete(); }
    }

    private static byte[] readStart(InputStream in, int max) throws java.io.IOException {
        java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream();
        byte[] b = new byte[32768]; int n;
        while (o.size() < max && (n = in.read(b, 0, Math.min(b.length, max - o.size()))) > 0) o.write(b, 0, n);
        return o.toByteArray();
    }

    private boolean looksLikeApk(Uri uri) {
        String type = resolver.getType(uri);
        return "application/vnd.android.package-archive".equals(type);
    }

    private File copyToCache(Uri uri) throws Exception {
        File dir = new File(context.getCacheDir(), "scan");
        dir.mkdirs();
        File tmp = File.createTempFile("scan_", ".apk", dir);
        boolean ok = false;
        try (InputStream in = resolver.openInputStream(uri); OutputStream out = new FileOutputStream(tmp)) {
            if (in == null) throw new IllegalStateException("cannot open");
            byte[] buf = new byte[65536]; int n; long total = 0;
            while ((n = in.read(buf)) > 0) {
                total += n;
                if (total > MAX_ARCHIVE_COPY) throw new java.io.IOException("too big");
                out.write(buf, 0, n);
            }
            ok = true;
        } finally { if (!ok) tmp.delete(); }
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
        try (android.os.ParcelFileDescriptor p = resolver.openFileDescriptor(uri, "r")) { if (p != null) return Math.max(0, p.getStatSize()); }   // 3.0.0
        catch (Exception ignored) {}
        return 0;
    }

    static String humanSize(long b) {
        if (b < 1024) return b + " B";
        if (b < 1024 * 1024) return String.format(Locale.ROOT, "%.1f KB", b / 1024.0);
        return String.format(Locale.ROOT, "%.1f MB", b / (1024.0 * 1024));
    }
}
