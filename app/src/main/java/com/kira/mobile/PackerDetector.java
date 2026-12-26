package com.kira.mobile;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * 2.8.0: recognises apps that HIDE their code. When the real code is encrypted, rules have nothing to read, but the wrapping
 * can still be seen: the app declares screens whose code is missing, carries a large encrypted file, uses a known protector
 * (packer), or its ZIP is damaged on purpose so that analysis tools fail while Android still installs it.
 * Protection alone is not malware (games and banks use it too): AppScanner weighs it together with what the app asks for.
 * Pure Java, tested offline.
 */
final class PackerDetector {
    private PackerDetector() {}

    static final class Result {
        /** Name of the commercial protector, or null. */
        String packer;
        /** Screens / services declared by the app, and how many of them have no code in the APK. */
        int declared, missing;
        /** A large encrypted-looking file inside ("assets/x.bin"), or null. */
        String payload;
        /** Android code hidden under another file type ("assets/logo.png"), or null. */
        String disguised;
        /** The ZIP is built to break analysis tools: what was found, or null. */
        String tampered;
        boolean limited;

        /** Most of the app's own code is not where it should be. */
        boolean codeHidden() { return missing >= 2 && missing * 2 >= declared; }
        boolean any() { return packer != null || payload != null && missing > 0 || disguised != null || tampered != null || codeHidden(); }

        String encode() {
            return s(packer) + "\u0001" + declared + "\u0001" + missing + "\u0001" + s(payload) + "\u0001" + s(disguised) + "\u0001" + s(tampered) + "\u0001" + (limited ? 1 : 0);
        }
        private static String s(String x) { return x == null ? "" : x.replaceAll("[\\p{Cntrl}|]", " "); }
        static Result decode(String t) {
            String[] p = t == null ? new String[0] : t.split("\u0001", -1);
            if (p.length != 7) return null;
            Result r = new Result();
            try { r.declared = Integer.parseInt(p[1]); r.missing = Integer.parseInt(p[2]); } catch (NumberFormatException e) { return null; }
            r.packer = n(p[0]); r.payload = n(p[3]); r.disguised = n(p[4]); r.tampered = n(p[5]); r.limited = "1".equals(p[6]);
            return r;
        }
        private static String n(String x) { return x.isEmpty() ? null : x; }
    }

    /** Library / file names left by well-known protectors (public knowledge). */
    private static final String[][] PACKERS = {
        {"libjiagu", "360 Jiagu"}, {"libsecexe", "Bangcle"}, {"libsecmain", "Bangcle"}, {"libsecshell", "Bangcle"}, {"libdexhelper", "Bangcle (SecNeo)"},
        {"libshella-", "Tencent Legu"}, {"libshellx-", "Tencent Legu"}, {"libshell-super", "Tencent Legu"}, {"libtup.so", "Tencent Legu"}, {"liblegudb.so", "Tencent Legu"},
        {"libexecmain.so", "Ijiami"}, {"ijiami.dat", "Ijiami"}, {"libchaosvmp", "NagaPT"}, {"libddog.so", "NagaPT"}, {"libfdog.so", "NagaPT"},
        {"libmobisec.so", "Alibaba"}, {"libbaiduprotect", "Baidu"}, {"libapkprotect", "APKProtect"}, {"libnqshield", "NQ Shield"}, {"libkwscmm.so", "Kiwisec"},
        {"libdexprotector", "DexProtector"}, {"libcovault-appsec", "AppSealing"}};

    private static final long MAX_DEX = 48L * 1024 * 1024;
    private static final int SAMPLE = 64 * 1024, MIN_PAYLOAD = 48 * 1024;

    /**
     * @param apks       the APK and its parts (split APKs), or just one file
     * @param components class names of the declared screens, services, receivers (real classes, not aliases)
     */
    static Result scan(List<File> apks, Collection<String> components) {
        Result r = new Result();
        Set<String> classes = new HashSet<String>();
        long left = MAX_DEX;
        boolean anyDex = false;
        for (File apk : apks) {
            if (r.tampered == null) r.tampered = tampering(apk);
            try (ZipFile z = new ZipFile(apk)) {
                for (Enumeration<? extends ZipEntry> en = z.entries(); en.hasMoreElements(); ) {
                    ZipEntry e = en.nextElement();
                    if (e.isDirectory()) continue;
                    String n = e.getName(), low = n.toLowerCase(Locale.ROOT), base = low.substring(low.lastIndexOf('/') + 1);
                    if (r.packer == null) for (String[] p : PACKERS) if (base.startsWith(p[0])) { r.packer = p[1]; break; }
                    if (n.indexOf('/') < 0 && n.startsWith("classes") && n.endsWith(".dex")) {
                        if (e.getSize() > left) { r.limited = true; continue; }
                        try (InputStream in = z.getInputStream(e)) {
                            byte[] b = readUpTo(in, (int) left);
                            left -= b.length;
                            Dex d = Dex.open(b);
                            if (d == null) r.limited = true; else { anyDex = true; classes.addAll(d.definedClasses()); }
                        } catch (Exception | OutOfMemoryError x) { r.limited = true; }
                    } else if ((low.startsWith("assets/") || low.startsWith("res/raw/") || low.startsWith("lib/") || n.indexOf('/') < 0) && !low.endsWith(".so"))
                        look(z, e, n, base, r);
                }
            } catch (Exception e) { r.limited = true; }
        }
        // with part of the code unread, "missing" would be a guess
        if (anyDex && !r.limited) {
            Set<String> own = new LinkedHashSet<String>(components);
            r.declared = own.size();
            for (String c : own) if (!classes.contains(c)) r.missing++;
        }
        return r;
    }

    private static final java.util.regex.Pattern PACKED_EXT = java.util.regex.Pattern.compile(".*\\.(png|jpe?g|webp|gif|heic|avif|mp3|ogg|opus|m4a|aac|flac|mp4|webm|mkv|3gp|zip|jar|apk|gz|br|xz|zst|7z|lzma|woff2?|ttf|otf|ktx2?|astc|basis|unity3d|bundle|ab|pak|obb|tflite|onnx|pdf|docx|xlsx|epub|p12|bks|jks)$");

    /** 3.0.2: the name says openly that it is Android code. ".dex.force-store" = Instagram's own browser part; "x.dex.png" still counts as disguised. */
    private static final java.util.regex.Pattern OPEN_DEX = java.util.regex.Pattern.compile(".*\\.dex(\\.(force-store|no-?compress|uncompressed))?$");

    private static void look(ZipFile z, ZipEntry e, String name, String base, Result r) {
        if (r.disguised != null && r.payload != null) return;
        long size = e.getSize();
        if (size >= 0 && size < 1024) return;
        boolean compressed = PACKED_EXT.matcher(base).matches();
        byte[] h;   // the first bytes are enough to recognise code; only a possible payload is sampled
        try (InputStream in = z.getInputStream(e)) { h = readUpTo(in, compressed || size < MIN_PAYLOAD ? 16 : SAMPLE); } catch (Exception x) { return; }
        if (h.length < 16) return;
        if (Dex.isDex(h, h.length) && !OPEN_DEX.matcher(base).matches()) { if (r.disguised == null) r.disguised = name; return; }
        if (r.payload == null && size >= MIN_PAYLOAD && h.length == SAMPLE && !knownFormat(h) && entropy(h, h.length) > 7.98) r.payload = name;
    }

    /** Compressed formats look random too: recognised by their first bytes. */
    private static boolean knownFormat(byte[] h) {
        int a = h[0] & 0xff, b = h[1] & 0xff, c = h[2] & 0xff, d = h[3] & 0xff;
        return a == 'P' && b == 'K' || a == 0x1f && b == 0x8b || a == 0x89 && b == 'P' || a == 0xff && (b == 0xd8 || (b & 0xe0) == 0xe0) || a == 'O' && b == 'g'
            || a == 'R' && b == 'I' || a == 'I' && b == 'D' || a == '7' && b == 'z' || a == 0xfd && b == '7' || a == 0x28 && b == 0xb5 || a == 'B' && b == 'Z'
            || a == 0x78 && (b == 0x01 || b == 0x9c || b == 0xda) || a == 0x5d && b == 0 || a == 'U' && b == 'n' && c == 'i' && d == 't'
            || h[4] == 'f' && h[5] == 't' && h[6] == 'y' && h[7] == 'p' || a == 'w' && b == 'O' && c == 'F' || a == 0x1a && b == 0x45;
    }

    /** Bits of information per byte: 8 = random (encrypted or compressed), about 4-6 = text or code. */
    static double entropy(byte[] b, int n) {
        int[] f = new int[256];
        for (int i = 0; i < n; i++) f[b[i] & 0xff]++;
        double e = 0;
        for (int x : f) if (x > 0) { double p = x / (double) n; e -= p * Math.log(p) / Math.log(2); }
        return e;
    }

    /**
     * Reads the list of files of the ZIP directly. Android ignores some fields that ordinary tools obey, so malware authors
     * set them to nonsense: "encrypted" flags, unknown compression methods, two files with the same important name.
     */
    static String tampering(File apk) {
        try (RandomAccessFile f = new RandomAccessFile(apk, "r")) {
            long len = f.length();
            byte[] first = new byte[4];
            if (len > 4) { f.readFully(first); if (Dex.isDex(first, 4)) return "are cod Android lipit înaintea arhivei (truc „Janus”)"; }
            int tail = (int) Math.min(len, 65557);
            byte[] t = new byte[tail];
            f.seek(len - tail); f.readFully(t);
            int p = -1;
            for (int i = tail - 22; i >= 0; i--) if (le32(t, i) == 0x06054b50L) { p = i; break; }
            if (p < 0) return null;
            int count = le16(t, p + 10);
            long size = le32(t, p + 12), off = le32(t, p + 16);
            if (size <= 0 || size > 32L * 1024 * 1024 || off + size > len) return null;
            byte[] c = new byte[(int) size];
            f.seek(off); f.readFully(c);
            Map<String, Integer> seen = new HashMap<String, Integer>();
            for (int i = 0, o = 0; i < count && o + 46 <= c.length && le32(c, o) == 0x02014b50L; i++) {
                int flags = le16(c, o + 8), method = le16(c, o + 10), nl = le16(c, o + 28), xl = le16(c, o + 30), cl = le16(c, o + 32);
                if (o + 46 + nl > c.length) break;
                String n = new String(c, o + 46, nl, "UTF-8");
                boolean core = n.equals("AndroidManifest.xml") || n.equals("resources.arsc") || n.matches("classes\\d*\\.dex");
                if ((flags & 1) != 0) return "marchează fals fișierul „" + n + "” ca protejat cu parolă, ca să nu poată fi analizat";
                if (core && method != 0 && method != 8) return "folosește un tip de compresie inexistent pentru „" + n + "”, ca să nu poată fi analizat";
                if (core && seen.put(n, 1) != null) return "conține de două ori fișierul „" + n + "”";
                o += 46 + nl + xl + cl;
            }
        } catch (Exception ignored) {}
        return null;
    }

    private static int le16(byte[] b, int o) { return (b[o] & 0xff) | (b[o + 1] & 0xff) << 8; }
    private static long le32(byte[] b, int o) { return le16(b, o) | (long) le16(b, o + 2) << 16; }

    static byte[] readUpTo(InputStream in, int max) throws IOException {
        ByteArrayOutputStream o = new ByteArrayOutputStream(Math.min(max, 1 << 16));
        byte[] buf = new byte[1 << 16];
        int left = max;
        for (int n; left > 0 && (n = in.read(buf, 0, Math.min(buf.length, left))) > 0; left -= n) o.write(buf, 0, n);
        return o.toByteArray();
    }

    /** What a verdict line says and weighs. sensitive = the app asks for access banking trojans need. */
    static List<Line> lines(Result r, boolean sensitive) { return lines(r, sensitive, false); }

    /**
     * 3.0.4: signed with the key its maker publishes (Instagram, banks…): how the maker packs its own code says nothing about danger.
     * An imitation cannot have this signature, so it is still judged by the lines below. A damaged archive still counts: code can be
     * glued to a signed APK ("Janus").
     */
    static Result unlessGenuine(Result r, KnownApps.Kind kind) {
        if (r == null || kind != KnownApps.Kind.GENUINE) return r;
        if (r.tampered == null) return null;
        Result t = new Result();
        t.tampered = r.tampered;
        return t;
    }

    /** overlay = the app can draw over other apps: with code disguised as another file that is enough, with a packer it is not (games do both). */
    static List<Line> lines(Result r, boolean sensitive, boolean overlay) {
        List<Line> out = new ArrayList<Line>();
        if (r.tampered != null) out.add(new Line(true, 60, "Fișierul aplicației " + r.tampered + ". Android o instalează, dar programele de analiză se blochează: un truc folosit de troieni, fără motiv legitim."));
        if (r.disguised != null) out.add(new Line(sensitive || overlay, sensitive || overlay ? 45 : 20, "Cod Android ascuns într-un fișier care se dă drept altceva („" + r.disguised + "”)."
            + (sensitive || overlay ? "" : " Singur nu dovedește nimic: aplicația nu cere acces la ecran, SMS, notificări sau instalarea altor aplicații.")));
        if (r.codeHidden()) {
            String what = "Codul adevărat este ascuns: " + r.missing + " din " + r.declared + " componente declarate lipsesc din aplicație"
                + (r.packer != null ? " (protecție " + r.packer + ")" : r.payload != null ? ", iar în ea e un fișier criptat („" + r.payload + "”)" : "") + ". Kira nu poate citi ce face.";
            if (sensitive) out.add(new Line(true, 50, what + " Împreună cu accesul pe care îl cere (ecran, SMS, notificări sau instalarea altor aplicații), este felul în care se ascund troienii bancari."));
            else out.add(new Line(false, 20, what + " Unele jocuri și aplicații chinezești fac asta ca să nu fie copiate; verifică de unde o ai."));
        } else if (r.packer != null)
            out.add(new Line(false, sensitive ? 20 : 10, "Cod protejat împotriva analizei (" + r.packer + "). Îl folosesc și aplicații legitime, dar Kira nu poate citi tot ce face."));
        return out;
    }

    static final class Line {
        final boolean suspicious; final int points; final String text;
        Line(boolean s, int p, String t) { suspicious = s; points = p; text = t; }
    }
}
