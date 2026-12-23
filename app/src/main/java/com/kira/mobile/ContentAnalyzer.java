package com.kira.mobile;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 2.4.0: decides what a rule match MEANS, given what kind of file it was found in, and walks archives.
 * Pure Java (no Android) so it is tested offline, including on Kira's own source archive.
 *
 * Why: the word "xmrig" in a README, in Kira's own rule file or in its signature database is a reference, not a miner.
 * The same word inside an executable is a real program. Kira now tells these apart:
 *   executable / library -> real detection;  script -> weak sign;  source code / documentation / data / signature
 *   databases -> "only a reference" (the file stays clean, the reason is explained).
 * EICAR is reported as the test file only when the file really IS the EICAR test file (it starts with the 68 characters).
 */
final class ContentAnalyzer {

    /** What the scanner needs from the phone (database, APK reader, temp folder). Tests pass simple stand-ins. */
    interface Hooks {
        /** Name of the malware with this SHA-256, or null. */
        String knownHash(String sha);
        /** Human name of the database that knows the hash. */
        String hashSource(String sha);
        /** True when a Knowledge Pack marks this exact file as a known false positive. */
        boolean allowedHash(String sha);
        /** Analyse an APK found inside an archive; null when not possible (tests). */
        Verdict scanApk(File apk, String name);
        File tempDir();
        boolean cancelled();
        /** 2.9.0: offline verdict for an address written inside a file; null when it cannot be judged here (tests). */
        default Verdict link(String url) { return null; }
    }

    enum Kind { EXECUTABLE, LIBRARY, APK, ARCHIVE, SCRIPT, SOURCE, DOCUMENT, DATA, MEDIA, OTHER }

    static final String SRC_YARA = "Reguli YARA (Kira)";
    static final long MAX_RULE_BYTES = 8L * 1024 * 1024;
    static final int HEAD = 512;

    private final ContentRules rules;
    private final YaraLite yara;
    private final Hooks hooks;

    ContentAnalyzer(ContentRules rules, YaraLite yara, Hooks hooks) { this.rules = rules; this.yara = yara; this.hooks = hooks; }

    // ================================================================== file kinds

    private static final Pattern EXT_SCRIPT = Pattern.compile("(?i).*\\.(sh|bash|zsh|ksh|bat|cmd|ps1|psm1|vbs|vbe|js|jse|mjs|wsf|wsh|hta|html?|xhtml|svg|php|pl|rb|lnk|scr|reg|inf|desktop|command|applescript)$");
    private static final Pattern EXT_SOURCE = Pattern.compile("(?i).*\\.(java|kt|kts|c|h|cc|cpp|cxx|hpp|hh|cs|go|rs|swift|m|mm|gradle|groovy|scala|ts|tsx|jsx|py|pyi|lua|dart|asm|s|vue|cmake|mk|makefile|pro|aidl|smali)$");
    private static final Pattern EXT_DOC = Pattern.compile("(?i).*\\.(md|markdown|txt|text|rst|adoc|org|pdf|doc|docx|docm|dot|dotx|odt|rtf|xls|xlsx|xlsm|ods|ppt|pptx|pptm|odp|epub|log|license|readme|changelog|man|1|tex)$");
    private static final Pattern EXT_DATA = Pattern.compile("(?i).*\\.(db|sqlite|sqlite3|db3|json|xml|yml|yaml|toml|ini|cfg|conf|properties|csv|tsv|dat|yar|yara|rules|sig|ndb|hdb|hsb|ldb|cvd|cld|lst|list|txt\\.gz|pro|gitignore|gitattributes|editorconfig|lock|sum|mod|pem|crt|cer|asc|gpg|sha256|md5)$");
    private static final Pattern EXT_MEDIA = Pattern.compile("(?i).*\\.(jpe?g|png|gif|webp|heic|bmp|ico|svgz|mp3|m4a|aac|ogg|opus|wav|flac|mp4|m4v|mov|mkv|avi|webm|3gp|ttf|otf|woff2?)$");
    private static final Pattern EXT_ARCHIVE = Pattern.compile("(?i).*\\.(zip|jar|aar|war|xapk|apks|apkm|7z|rar|gz|tgz|bz2|xz|zst|tar|cab|iso|img|dmg|lz|lzma)$");
    private static final Pattern NAMES_DOC = Pattern.compile("(?i)(readme|license|licence|copying|notice|changelog|changes|authors|contributors|install|todo)(\\.[a-z]+)?");

    static Kind kind(String name, byte[] h, int n) {
        String lower = name == null ? "" : name.toLowerCase(Locale.ROOT);
        String base = lower.substring(lower.lastIndexOf('/') + 1);
        if (n >= 4) {
            if ((h[0] & 255) == 0x7f && h[1] == 'E' && h[2] == 'L' && h[3] == 'F')
                return base.endsWith(".so") || base.contains(".so.") ? Kind.LIBRARY : Kind.EXECUTABLE;
            if (h[0] == 'M' && h[1] == 'Z') return base.endsWith(".dll") || base.endsWith(".ocx") || base.endsWith(".sys") ? Kind.LIBRARY : Kind.EXECUTABLE;
            if (h[0] == 'd' && h[1] == 'e' && h[2] == 'x' && h[3] == '\n') return Kind.EXECUTABLE;
            int m = ((h[0] & 255) << 24) | ((h[1] & 255) << 16) | ((h[2] & 255) << 8) | (h[3] & 255);
            if (m == 0xFEEDFACE || m == 0xFEEDFACF || m == 0xCEFAEDFE || m == 0xCFFAEDFE) return base.endsWith(".dylib") ? Kind.LIBRARY : Kind.EXECUTABLE;
            if (m == 0xCAFEBABE) return Kind.EXECUTABLE;                                       // Java class / fat Mach-O
            if (n >= 16 && new String(h, 0, 15, java.nio.charset.StandardCharsets.ISO_8859_1).equals("SQLite format 3")) return Kind.DATA;
            if (h[0] == 'P' && h[1] == 'K' && h[2] == 3 && h[3] == 4) {
                if (base.matches(".*\\.(apk|xapk|apks|apkm)$")) return Kind.APK;
                if (base.matches(".*\\.(docx|docm|xlsx|xlsm|pptx|pptm|odt|ods|odp|epub)$")) return Kind.DOCUMENT;
                return Kind.ARCHIVE;
            }
            if (h[0] == '%' && h[1] == 'P' && h[2] == 'D' && h[3] == 'F') return Kind.DOCUMENT;
            if (h[0] == '#' && h[1] == '!') return Kind.SCRIPT;
            if (openableArchive(h, n) != null || unsupportedArchive(h, n) != null) return Kind.ARCHIVE;
        }
        if (EXT_SCRIPT.matcher(base).matches()) return Kind.SCRIPT;
        if (EXT_SOURCE.matcher(base).matches()) return Kind.SOURCE;
        if (EXT_DATA.matcher(base).matches()) return Kind.DATA;
        if (EXT_DOC.matcher(base).matches() || NAMES_DOC.matcher(base).matches()) return Kind.DOCUMENT;
        if (EXT_MEDIA.matcher(base).matches()) return Kind.MEDIA;
        if (EXT_ARCHIVE.matcher(base).matches()) return Kind.ARCHIVE;
        if (base.equals("gradlew") || base.equals("mvnw") || base.equals("makefile") || base.equals("dockerfile")) return Kind.SCRIPT;
        return Kind.OTHER;
    }

    /** 7z, RAR, GZIP and TAR, opened by {@link ArchiveSource}. Returns the format name, or null. */
    static String openableArchive(byte[] h, int n) {
        if (n >= 6 && h[0] == '7' && h[1] == 'z' && (h[2] & 255) == 0xBC && (h[3] & 255) == 0xAF && h[4] == 0x27 && h[5] == 0x1C) return "7z";
        if (n >= 3 && (h[0] & 255) == 0x1F && (h[1] & 255) == 0x8B && h[2] == 8) return "GZIP";
        if (n >= 263 && h[257] == 'u' && h[258] == 's' && h[259] == 't' && h[260] == 'a' && h[261] == 'r') return "TAR";
        if (n >= 6 && h[0] == 'R' && h[1] == 'a' && h[2] == 'r' && h[3] == '!' && h[4] == 0x1A && h[5] == 0x07) return "RAR";
        return null;
    }

    /** Formats Kira cannot open. Returns the format name, or null. */
    static String unsupportedArchive(byte[] h, int n) {
        if (n >= 3 && h[0] == 'B' && h[1] == 'Z' && h[2] == 'h') return "BZIP2";
        if (n >= 6 && (h[0] & 255) == 0xFD && h[1] == '7' && h[2] == 'z' && h[3] == 'X' && h[4] == 'Z') return "XZ";
        if (n >= 4 && (h[0] & 255) == 0x28 && (h[1] & 255) == 0xB5 && (h[2] & 255) == 0x2F && (h[3] & 255) == 0xFD) return "Zstandard";
        if (n >= 4 && h[0] == 'M' && h[1] == 'S' && h[2] == 'C' && h[3] == 'F') return "CAB";
        return null;
    }

    private static boolean referenceOnly(Kind k) { return k == Kind.SOURCE || k == Kind.DOCUMENT || k == Kind.DATA || k == Kind.MEDIA; }

    static String kindName(Kind k) {
        switch (k) {
            case EXECUTABLE: return "program executabil";
            case LIBRARY: return "bibliotecă de cod";
            case APK: return "aplicație Android";
            case ARCHIVE: return "arhivă";
            case SCRIPT: return "script";
            case SOURCE: return "cod sursă";
            case DOCUMENT: return "document / documentație";
            case DATA: return "date / bază de semnături";
            case MEDIA: return "imagine / media";
            default: return "fișier";
        }
    }

    // ================================================================== EICAR

    /** Built at run time: the full test string must NOT appear in Kira's own code (classes.dex), otherwise Kira's APK
     *  would be flagged by Kira itself and by other antiviruses. Kept reversed in the code. */
    static final String EICAR = new StringBuilder("*H+H$!ELIF-TSET-SURIVITNA-DRADNATS-RACIE$}7)CC7)^P(45XZP\\4[PA@%P!O5X").reverse().toString();

    /** The official definition: the file starts with the 68 EICAR characters, may be followed by white space, at most 128 bytes. */
    static boolean isEicarFile(byte[] h, int n, long size) {
        if (size > 128 || n < 68) return false;
        int start = 0;
        if (n >= 3 && (h[0] & 255) == 0xEF && (h[1] & 255) == 0xBB && (h[2] & 255) == 0xBF) start = 3;   // UTF-8 BOM (Notepad)
        if (n - start < 68) return false;
        for (int i = 0; i < 68; i++) if (h[start + i] != EICAR.charAt(i)) return false;
        for (int i = start + 68; i < n; i++) { int b = h[i] & 255; if (b != ' ' && b != '\t' && b != '\r' && b != '\n' && b != 0x1A) return false; }
        return true;
    }

    // ================================================================== rule results in context

    /**
     * Turns rule / YARA matches into verdict lines, according to the kind of file.
     * @param where null for the scanned file itself, or "archive › entry" for something inside an archive.
     */
    void applyMatches(List<ContentRules.Rule> matched, List<YaraLite.Rule> yaraHits, Kind kind, String where,
                      byte[] head, int headLen, long size, Verdict v) {
        String pre = where == null ? "" : "În arhivă („" + abbreviate(where) + "”): ";
        boolean ref = referenceOnly(kind);
        List<String> refs = new ArrayList<String>();          // text-only mentions: one explanation per file
        for (ContentRules.Rule r : matched) {
            if ("apk".equals(r.scope) || "hint".equals(r.severity)) continue;
            if ("EICAR_TEST".equals(r.id)) {
                if (isEicarFile(head, headLen, size)) {
                    v.add(Verdict.Level.MALWARE, 100, pre + r.description);
                    v.confirmed = true; v.src("EICAR (fișier de test standard)");
                    if (v.category == null) v.category = "Fișier de test EICAR (inofensiv, folosit pentru verificarea antivirusurilor)";
                } else if (ref) refs.add("textul de test EICAR");
                else v.add(Verdict.Level.INFO, 5, pre + "Conține șirul de test EICAR în interior, dar nu este fișierul de test standard (care începe cu el). Inofensiv.");
                continue;
            }
            if (r.id.startsWith("MINER")) {
                if (ref) { if (!refs.contains("un miner de criptomonede (Monero)")) refs.add("un miner de criptomonede (Monero)"); }
                else minerLine(r, kind, pre, v);
                continue;
            }
            if (ref) { if (!"info".equals(r.severity)) refs.add("„" + lowerFirst(r.description) + "”"); continue; }
            if ("malware".equals(r.severity)) { v.add(Verdict.Level.MALWARE, 90, pre + r.description); v.src(Verdict.SRC_RULES); }
            else if ("suspicious".equals(r.severity)) { v.add(Verdict.Level.SUSPICIOUS, 35, pre + r.description); v.src(Verdict.SRC_RULES); }
            else if ("file".equals(r.scope)) { v.add(Verdict.Level.INFO, 5, pre + r.description); v.src(Verdict.SRC_RULES); }
        }
        if (yaraHits != null) for (YaraLite.Rule y : yaraHits) {
            if ("apk".equals(y.scope)) continue;
            if (ref && !"info".equals(y.severity) && kind != Kind.DOCUMENT) { refs.add("regula YARA " + y.name); continue; }
            String text = pre + y.description + " (regula " + y.name + ")";
            if ("malware".equals(y.severity)) v.add(Verdict.Level.MALWARE, 90, text);
            else if ("suspicious".equals(y.severity)) v.add(Verdict.Level.SUSPICIOUS, 40, text);
            else v.add(Verdict.Level.INFO, 5, text);
            v.src(SRC_YARA);
            if (y.category != null && v.category == null) v.category = y.category;
        }
        if (!refs.isEmpty()) {
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < refs.size() && i < 5; i++) { if (b.length() > 0) b.append(", "); b.append(refs.get(i)); }
            if (refs.size() > 5) b.append(" și încă ").append(refs.size() - 5);
            v.add(Verdict.Level.CLEAN, 0, pre + capitalize(kindName(kind)) + " care doar menționează " + b
                + ". Este text (documentație, cod sursă, reguli sau semnături ale unui antivirus), nu un program activ: doar o referință.");
        }
    }

    private static String lowerFirst(String s) { return s.isEmpty() ? s : Character.toLowerCase(s.charAt(0)) + s.substring(1); }
    private static String capitalize(String s) { return s.isEmpty() ? s : Character.toUpperCase(s.charAt(0)) + s.substring(1); }

    /** XMRig & co.: executable, library, script, source, documentation and signature references are different things. */
    private static void minerLine(ContentRules.Rule r, Kind kind, String pre, Verdict v) {
        switch (kind) {
            case EXECUTABLE:
                v.add(Verdict.Level.SUSPICIOUS, 60, pre + "Program de minat criptomonede (executabil de minat Monero sau similar). Dacă nu l-ai descărcat tu intenționat, șterge-l: consumă procesorul și bateria.");
                v.src(Verdict.SRC_RULES);
                if (v.category == null) v.category = "Miner – executabil";
                break;
            case LIBRARY:
                v.add(Verdict.Level.SUSPICIOUS, 50, pre + "Bibliotecă de minat criptomonede (cod de minat Monero sau similar) folosită de un program.");
                v.src(Verdict.SRC_RULES);
                if (v.category == null) v.category = "Miner – bibliotecă";
                break;
            case SCRIPT:
                v.add(Verdict.Level.INFO, 10, pre + "Script care menționează sau pornește un miner de criptomonede. Verifică de unde provine.");
                v.src(Verdict.SRC_RULES);
                if (v.category == null) v.category = "Miner – script";
                break;
            case SOURCE:
                v.add(Verdict.Level.CLEAN, 0, pre + "Cod sursă care menționează un miner de criptomonede: este text, nu un program care rulează.");
                break;
            case DOCUMENT:
                v.add(Verdict.Level.CLEAN, 0, pre + "Documentație care menționează un miner de criptomonede: doar text.");
                break;
            case DATA: case MEDIA:
                v.add(Verdict.Level.CLEAN, 0, pre + "Bază de date / listă de semnături care conține numele unui miner (de ex. regulile unui antivirus): referință, nu program.");
                break;
            default:
                v.add(Verdict.Level.SUSPICIOUS, 40, pre + r.description + " (fișier de tip necunoscut: verifică-l).");
                v.src(Verdict.SRC_RULES);
        }
    }

    // ================================================================== what the file would do when opened (2.9.0)

    /** Adds the findings of {@link FileClues} and judges the links written in the file. */
    void applyClues(String name, byte[] data, int len, String where, Verdict v) {
        String pre = where == null ? "" : "În arhivă („" + abbreviate(where) + "”): ";
        FileClues.Result c = FileClues.look(name, data, len);
        for (FileClues.Finding f : c.findings) {
            boolean said = false;
            if (f.same != null) for (String r : v.reasons) if (r.contains("(regula " + f.same + ")")) said = true;
            if (said) { v.raise(f.level); continue; }
            v.add(f.level, f.points, pre + f.text);
            v.src(Verdict.SRC_HEURISTIC);
        }
        int bad = 0; String shown = null; Verdict worst = null;
        for (String u : c.links) {
            if (hooks.cancelled()) break;
            Verdict l = hooks.link(u);
            if (l == null || l.level != Verdict.Level.SUSPICIOUS && l.level != Verdict.Level.MALWARE) continue;
            bad++;
            if (worst == null || l.level.ordinal() > worst.level.ordinal() || l.level == worst.level && l.riskScore > worst.riskScore) { worst = l; shown = u; }
        }
        if (worst == null) return;
        String why = worst.reasons.isEmpty() ? "" : " " + worst.reasons.get(0);
        v.add(worst.level, Math.max(45, Math.min(90, worst.riskScore)), pre + (bad == 1 ? "Conține un link periculos" : "Conține " + bad + " linkuri periculoase, de exemplu")
            + " („" + abbreviate(shown) + "”)." + why + " Nu îl deschide.");
        v.sources.addAll(worst.sources);
        if (v.category == null) v.category = "Fișier cu link periculos";
    }

    // ================================================================== archives

    static final int MAX_ZIP_DEPTH = 3, MAX_ZIP_ENTRIES = 5000;
    static final long MAX_ZIP_TOTAL = 300L * 1024 * 1024, MAX_ZIP_ENTRY = 100L * 1024 * 1024;
    private static final Pattern RISKY_IN_ARCHIVE = Pattern.compile("(?i).*\\.(apk|xapk|exe|scr|bat|cmd|com|js|vbs|jar|hta|lnk|ps1|msi|dex|sh)$");
    static final Pattern DOUBLE_EXT = Pattern.compile(
        "(?i).*\\.(pdf|jpe?g|png|gif|docx?|xlsx?|pptx?|txt|mp3|mp4|mov|zip)\\s*\\.(apk|xapk|apks|exe|scr|bat|cmd|com|js|vbs|jar|sh|dex)$");
    /** Developer tools found in almost every source project: present ≠ dangerous. */
    private static final Pattern DEV_TOOL = Pattern.compile("(?i)(?:^|.*/)(?:gradle/wrapper/gradle-wrapper\\.jar|gradlew|gradlew\\.bat|mvnw|mvnw\\.cmd|\\.mvn/wrapper/maven-wrapper\\.jar)$");
    private static final Pattern PROJECT_MARKER = Pattern.compile("(?i)(?:^|.*/)(?:build\\.gradle(?:\\.kts)?|settings\\.gradle(?:\\.kts)?|pom\\.xml|package\\.json|cargo\\.toml|cmakelists\\.txt|go\\.mod|setup\\.py|pyproject\\.toml|gradlew|androidmanifest\\.xml|makefile|meson\\.build)$|^\\.git/.*|.*/\\.git/.*");

    /** Per-archive memory: scripts are judged at the end, once it is known whether this is a source project. */
    static final class ZipState {
        long expanded, entries;
        boolean project;
        final List<String> programs = new ArrayList<String>();
        final Set<String> devTools = new LinkedHashSet<String>();
        int skippedDeep;
    }

    /**
     * Walks an archive (ZIP, and since 2.8.0 also 7z and RAR) without extracting it to storage. Limits protect against zip bombs: depth 3, 5000 entries,
     * 300 MB uncompressed in total, 100 MB per entry. A damaged archive is reported as "Corupt", a password
     * protected one and too-deep nesting as "Analiză parțială": never as "Curat".
     */
    void scanZip(InputStream raw, String archiveName, long archiveSize, int depth, Verdict v, ZipState st, boolean office) {
        scan(ArchiveSource.zip(new java.util.zip.ZipInputStream(raw)), archiveName, archiveSize, depth, v, st, office);
    }

    /** 2.8.0: 7z or RAR file. {@code format} comes from {@link #openableArchive}. */
    void scanArchive(File f, String format, String archiveName, Verdict v, ZipState st) {
        try (ArchiveSource src = ArchiveSource.open(f, format)) { scan(src, archiveName, f.length(), 0, v, st, false); }
        catch (Exception e) { explain(e, archiveName, v); }
    }

    private void scan(ArchiveSource src, String archiveName, long archiveSize, int depth, Verdict v, ZipState st, boolean office) {
        try {
            walk(src, archiveName, archiveSize, depth, v, st, office);
        } catch (Exception e) {
            explain(e, archiveName, v);
        } catch (OutOfMemoryError e) {
            v.incomplete(Verdict.Status.PARTIAL, "Arhiva „" + abbreviate(archiveName) + "” cere prea multă memorie ca să fie verificată complet pe acest telefon.");
        }
        if (depth == 0) finishArchive(v, st);
    }

    private static void explain(Exception e, String archiveName, Verdict v) {
        if (e instanceof ArchiveSource.Locked)
            v.incomplete(Verdict.Status.PARTIAL, "Arhiva „" + abbreviate(archiveName) + "” este protejată cu parolă, inclusiv lista de fișiere: conținutul NU a fost verificat.");
        else if (e instanceof ArchiveSource.Unsupported)
            v.incomplete(Verdict.Status.PARTIAL, "Arhiva „" + abbreviate(archiveName) + "” folosește o variantă pe care Kira nu o poate deschide (" + e.getMessage() + "): fișierele din ea NU au fost verificate.");
        else if (e instanceof java.util.zip.ZipException) {
            String m = String.valueOf(e.getMessage()).toLowerCase(Locale.ROOT);
            if (m.contains("encrypt")) v.incomplete(Verdict.Status.PARTIAL, "Arhiva „" + abbreviate(archiveName) + "” este protejată cu parolă: fișierele criptate din ea nu pot fi verificate.");
            else v.incomplete(Verdict.Status.CORRUPT, "Arhiva „" + abbreviate(archiveName) + "” este coruptă sau incompletă (" + e.getMessage() + "). Ce s-a putut citi a fost verificat.");
        } else if (e instanceof java.io.EOFException)
            v.incomplete(Verdict.Status.CORRUPT, "Arhiva „" + abbreviate(archiveName) + "” se termină brusc (descărcare incompletă?). Ce s-a putut citi a fost verificat.");
        else
            v.incomplete(Verdict.Status.PARTIAL, "Arhiva „" + abbreviate(archiveName) + "” nu a putut fi citită complet (" + TolerantInputStream.describe(e) + ").");
    }

    private void walk(ArchiveSource src, String archiveName, long archiveSize, int depth, Verdict v, ZipState st, boolean office) throws Exception {
        Map<String, Integer> unread = new LinkedHashMap<String, Integer>();       // reason → files that could not be read
        try { walk(src, archiveName, archiveSize, depth, v, st, office, unread); }
        finally {
            for (Map.Entry<String, Integer> u : unread.entrySet())
                v.incomplete(Verdict.Status.PARTIAL, (u.getValue() == 1 ? "Un fișier" : u.getValue() + (u.getValue() < 20 ? " fișiere" : " de fișiere")) + " din „" + abbreviate(archiveName) + "” nu " + (u.getValue() == 1 ? "a" : "au") + " putut fi verificat" + (u.getValue() == 1 ? "" : "e") + ": " + u.getKey() + ".");
        }
    }

    private void walk(ArchiveSource src, String archiveName, long archiveSize, int depth, Verdict v, ZipState st, boolean office, Map<String, Integer> unread) throws Exception {
        byte[] buf = new byte[65536];
        int seen = 0;
        while (src.next()) {
            seen++;
            if (++st.entries > MAX_ZIP_ENTRIES) { v.incomplete(Verdict.Status.PARTIAL, "Arhivă cu peste " + MAX_ZIP_ENTRIES + " de fișiere: restul nu a fost verificat."); return; }
            String en = src.name;
            if (PROJECT_MARKER.matcher(en).matches()) st.project = true;
            int early = 0;
            if (src.directory) {
                // 3.0.0: a "folder" that carries data is a file with a trick name (packers use it so that tools skip the code)
                try { early = Math.max(0, src.read(buf)); } catch (java.io.IOException ex) { early = 0; }
                if (early == 0) continue;
                while (en.endsWith("/")) en = en.substring(0, en.length() - 1);
            }
            String shortName = en.substring(en.lastIndexOf('/') + 1);
            String lowerShort = shortName.toLowerCase(Locale.ROOT);
            String where = archiveName + " › " + en;
            if (en.contains("../") || en.startsWith("/")) v.add(Verdict.Level.SUSPICIOUS, 40, "Arhivă care încearcă să scrie în afara folderului (" + abbreviate(en) + ").");
            if (DOUBLE_EXT.matcher(shortName).matches()) v.add(Verdict.Level.SUSPICIOUS, 50, "În arhivă: fișier cu extensie dublă „" + shortName + "”.");
            if (office && lowerShort.equals("vbaproject.bin")) { v.add(Verdict.Level.INFO, 10, "Documentul conține macro-uri (cod VBA). Nu activa macro-urile dacă nu știi sigur de unde vine."); if (v.category == null) v.category = "Document cu macro-uri"; }
            boolean nestedZip = lowerShort.matches(".*\\.(zip|jar|apk|xapk|apks|aar)$");
            String format = null;                                         // 7z or RAR inside, recognised by content
            boolean apk = lowerShort.endsWith(".apk");
            boolean devTool = DEV_TOOL.matcher(en).matches();
            if (src.unreadable != null) {
                count(unread, src.unreadable);
                if (!devTool && RISKY_IN_ARCHIVE.matcher(shortName).matches()) st.programs.add(en);
                continue;
            }
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            ContentRules.Matcher m = rules.newMatcher();
            YaraLite.Scanner ys = yara == null ? null : yara.newScanner();
            File tmp = null; OutputStream tmpOut = null;
            byte[] head = new byte[HEAD]; int headLen = 0;
            java.io.ByteArrayOutputStream clue = null;
            FileClues.Finding trick = FileClues.name(shortName);
            if (trick != null) { v.add(trick.level, trick.points, "În arhivă: " + trick.text); v.src(Verdict.SRC_HEURISTIC); }
            long n = 0; int r; long ruleFed = 0; boolean damaged = false, complete = false;
            try {
                while ((r = early > 0 ? early : src.read(buf)) > 0) {
                    early = 0;
                    if (n == 0) {
                        byte[] more = r < HEAD ? new byte[HEAD] : null;           // some readers give the first bytes in small pieces
                        for (int k; more != null && r < HEAD && (k = src.read(more)) > 0; ) { System.arraycopy(more, 0, buf, r, k); r += k; }
                        format = openableArchive(buf, r);
                        if (FileClues.wants(shortName, buf, r)) clue = new java.io.ByteArrayOutputStream();
                        if (nestedZip || format != null) {
                            if (depth < MAX_ZIP_DEPTH) {
                                File dir = hooks.tempDir(); dir.mkdirs();
                                tmp = File.createTempFile("zip_", ".bin", dir);
                                tmpOut = new FileOutputStream(tmp);
                            } else st.skippedDeep++;
                        }
                    }
                    if (headLen < HEAD) { int c = Math.min(HEAD - headLen, r); System.arraycopy(buf, 0, head, headLen, c); headLen += c; }
                    n += r; st.expanded += r;
                    if (n > MAX_ZIP_ENTRY || st.expanded > MAX_ZIP_TOTAL) {
                        long ratio = archiveSize > 0 ? st.expanded / Math.max(1, archiveSize) : 0;
                        if (ratio > 100) v.add(Verdict.Level.SUSPICIOUS, 60, "Posibilă „bombă ZIP”: se dezarhivează de peste " + ratio + " de ori mai mare decât arhiva. Kira a oprit dezarhivarea.");
                        v.incomplete(Verdict.Status.PARTIAL, "Arhivă foarte mare: verificată doar până la " + (MAX_ZIP_TOTAL / (1024 * 1024)) + " MB dezarhivați.");
                        return;
                    }
                    md.update(buf, 0, r);
                    if (tmpOut != null) tmpOut.write(buf, 0, r);
                    if (clue != null && clue.size() < FileClues.MAX_BYTES) clue.write(buf, 0, (int) Math.min(r, FileClues.MAX_BYTES - clue.size()));
                    if (ruleFed < MAX_RULE_BYTES) { m.feed(buf, r); if (ys != null) ys.feed(buf, r); ruleFed += r; }
                    if (hooks.cancelled()) { v.incomplete(Verdict.Status.PARTIAL, "Scanarea a fost oprită înainte de finalul arhivei."); return; }
                }
                complete = true;
            } catch (java.io.IOException ex) {
                if (!src.skipsDamaged) throw ex;
                damaged = complete = true;                                // what could be read is still checked by the rules
                count(unread, ex instanceof ArchiveSource.Unsupported ? ex.getMessage() : "deteriorat");
            } finally {
                if (tmpOut != null) tmpOut.close();
                if (tmp != null && (!complete || damaged)) { tmp.delete(); tmp = null; }
            }
            String sha = Hashing.hex(md.digest());
            if (hooks.allowedHash(sha)) { if (tmp != null) tmp.delete(); continue; }
            String known = hooks.knownHash(sha);
            if (known != null) {
                v.add(Verdict.Level.MALWARE, 100, "În arhivă: „" + abbreviate(en) + "” este malware cunoscut: " + known);
                v.confirmed = true; v.src(hooks.hashSource(sha));
            }
            Kind k = kind(en, head, headLen);
            applyMatches(m.matches(), ys == null ? null : ys.matches(n, head, headLen), k, where, head, headLen, n, v);
            if (clue != null && !referenceProject(st, k)) applyClues(shortName, clue.toByteArray(), clue.size(), where, v);
            String fmt = unsupportedArchive(head, headLen);
            if (fmt != null) v.incomplete(Verdict.Status.PARTIAL, "Conține arhiva „" + abbreviate(en) + "” (" + fmt + "): Kira nu poate deschide acest format, fișierele din ea NU au fost verificate.");
            if (devTool) st.devTools.add(shortName);
            else if (RISKY_IN_ARCHIVE.matcher(shortName).matches() && !apk) st.programs.add(en);
            if (tmp != null) {
                try {
                    if (format != null) {
                        try (ArchiveSource inner = ArchiveSource.open(tmp, format)) { walk(inner, where, tmp.length(), depth + 1, v, st, false); }
                        catch (java.io.IOException ze) { explain(ze, where, v); }
                    } else if (apk) {
                        Verdict inner = hooks.scanApk(tmp, shortName);
                        if (inner == null) v.incomplete(Verdict.Status.PARTIAL, "Aplicația „" + shortName + "” din arhivă nu a putut fi analizată aici.");
                        else if (inner.level != Verdict.Level.CLEAN && inner.level != Verdict.Level.INFO || inner.riskScore >= 20) {
                            for (String reason : inner.reasons) v.add(inner.level, 0, "În " + shortName + ": " + reason);
                            v.sources.addAll(inner.sources);
                            v.riskScore = Math.max(v.riskScore, inner.riskScore);
                            v.confirmed |= inner.confirmed;
                        } else v.add(Verdict.Level.CLEAN, 0, "Arhiva conține aplicația " + inner.target + " (fără probleme găsite).");
                        if (inner != null && inner.capabilities != null && v.capabilities == null) v.capabilities = "În " + shortName + ": " + inner.capabilities;
                        if (inner != null && (inner.limited || inner.status != Verdict.Status.FULL)) v.incomplete(Verdict.Status.PARTIAL, null);
                    } else if (!devTool || !lowerShort.endsWith(".jar")) {
                        try (InputStream nested = new java.io.FileInputStream(tmp)) {
                            walk(ArchiveSource.zip(new java.util.zip.ZipInputStream(nested)), where, tmp.length(), depth + 1, v, st, false);
                        } catch (java.util.zip.ZipException ze) {
                            v.incomplete(Verdict.Status.PARTIAL, "Arhiva interioară „" + abbreviate(en) + "” este coruptă sau protejată cu parolă.");
                        }
                    }
                } finally { tmp.delete(); }
            }
        }
        if (seen == 0 && depth == 0) v.incomplete(Verdict.Status.CORRUPT, "Arhiva „" + abbreviate(archiveName) + "” nu conține niciun fișier care să poată fi citit (coruptă sau în alt format).");
    }

    /** Build scripts and web pages of a source project are judged as a whole ({@link #finishArchive}), not one by one. */
    private static boolean referenceProject(ZipState st, Kind k) { return st.project && k == Kind.SCRIPT; }

    private static void count(Map<String, Integer> m, String k) { Integer c = m.get(k); m.put(k, c == null ? 1 : c + 1); }

    /** One clear line for build scripts / developer tools instead of a warning per file. */
    private static void finishArchive(Verdict v, ZipState st) {
        if (st.skippedDeep > 0) v.incomplete(Verdict.Status.PARTIAL, st.skippedDeep + " arhive aflate la peste " + MAX_ZIP_DEPTH + " niveluri de adâncime nu au fost deschise.");
        if (!st.devTools.isEmpty())
            v.add(Verdict.Level.CLEAN, 0, "Instrumente de dezvoltare cunoscute (" + join(st.devTools) + "): normale în orice proiect de cod, nu sunt periculoase doar pentru că există.");
        if (st.programs.isEmpty()) return;
        if (st.project) {
            v.add(Verdict.Level.CLEAN, 0, "Proiect de cod sursă: conține " + st.programs.size() + (st.programs.size() == 1 ? " script" : " scripturi") + " de compilare/instalare ("
                + abbreviateList(st.programs) + "). Sunt normale într-un proiect; au fost verificate cu regulile Kira.");
            if (v.category == null) v.category = "Arhivă cu cod sursă";
        } else {
            v.add(Verdict.Level.INFO, Math.min(20, 5 + 5 * st.programs.size()), "Arhiva conține " + st.programs.size() + (st.programs.size() == 1 ? " program/script" : " programe/scripturi")
                + ": " + abbreviateList(st.programs) + ". Deschide-le doar dacă știi de unde vin.");
        }
    }

    private static String abbreviateList(List<String> l) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < l.size() && i < 4; i++) { if (b.length() > 0) b.append(", "); b.append(abbreviate(l.get(i))); }
        if (l.size() > 4) b.append(" și încă ").append(l.size() - 4);
        return b.toString();
    }

    private static String join(Set<String> s) {
        StringBuilder b = new StringBuilder();
        for (String x : s) { if (b.length() > 0) b.append(", "); b.append(x); }
        return b.toString();
    }

    static String abbreviate(String s) { return s.length() <= 60 ? s : "…" + s.substring(s.length() - 59); }
}
