package com.kira.mobile;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * 2.8.0: recognises relatives of a known virus. A new version has another file fingerprint (SHA-256), but most of its code is
 * the same. Every method becomes one number computed from its instructions and from the Android functions it calls: names,
 * texts, icons and addresses do not count, so renaming or repackaging does not hide it. 128 numbers (MinHash) describe the
 * whole set, and the share of equal numbers estimates how much code two apps have in common.
 *
 * Known prints come from: malware CONFIRMED on this phone (kept locally, automatically) and Knowledge Packs
 * (lists/code_prints.txt). None are bundled: Kira has no legally usable malware samples to compute them from.
 * Pure Java, tested offline.
 */
final class CodePrint {
    static final int SIZE = 128;
    /** Fewer own methods than this say nothing (a tiny app made only of libraries). */
    static final int MIN_METHODS = 40;
    static final double SAME_FAMILY = 0.80, SIMILAR = 0.60;
    private static final long MAX_TOTAL = 40L * 1024 * 1024;

    final int[] mins = new int[SIZE];
    int methods;

    CodePrint() { Arrays.fill(mins, -1); }

    // ------------------------------------------------------------------ building

    /** Code shared by almost every app: it would make unrelated apps look alike. */
    private static final String[] LIBRARIES = {
        "Landroidx/", "Landroid/support/", "Lkotlin/", "Lkotlinx/", "Lcom/google/", "Lcom/facebook/", "Lokhttp3/", "Lokio/", "Lretrofit2/",
        "Lio/flutter/", "Lorg/apache/", "Lcom/bumptech/", "Lio/reactivex/", "Ldagger/", "Lorg/json/", "Lcom/squareup/", "Lorg/chromium/", "Lcom/unity3d/",
        "Lcom/android/", "Ljavax/", "Lorg/intellij/", "Lorg/jetbrains/", "Lio/grpc/", "Lcom/airbnb/lottie/", "Lcom/fasterxml/", "Lorg/slf4j/", "Lcom/applovin/",
        "Lcom/ironsource/", "Lcom/bytedance/", "Lcom/adjust/", "Lcom/appsflyer/", "Lio/sentry/", "Lcom/swmansion/", "Lorg/bouncycastle/", "Lcom/journeyapps/"};

    private static boolean library(String cls) { for (String l : LIBRARIES) if (cls.startsWith(l)) return true; return false; }

    /** Print of an APK, or null when it has too little own code to compare. */
    static CodePrint of(File apk) {
        CodePrint p = new CodePrint();
        long left = MAX_TOTAL;
        try (ZipFile z = new ZipFile(apk)) {
            for (Enumeration<? extends ZipEntry> en = z.entries(); en.hasMoreElements(); ) {
                ZipEntry e = en.nextElement();
                String n = e.getName();
                if (n.indexOf('/') >= 0 || !n.startsWith("classes") || !n.endsWith(".dex") || e.getSize() > left) continue;
                byte[] dex;
                try (InputStream in = z.getInputStream(e)) { dex = PackerDetector.readUpTo(in, (int) left); }
                left -= dex.length;
                p.addDex(dex);
            }
        } catch (Exception | OutOfMemoryError e) { return null; }
        return p.methods >= MIN_METHODS ? p : null;
    }

    void addDex(byte[] bytes) {
        final Dex d = Dex.open(bytes);
        if (d == null) return;
        Dex.MethodVisitor v = new Dex.MethodVisitor() {
            @Override public void method(int code, int insns, int units) { long h = hash(d, insns, units); if (h != 0) add(h); }
        };
        for (int i = 0; i < d.classCount(); i++) if (!library(d.className(i))) d.methods(i, v);
    }

    /** One number for a method; 0 when it is too short to be characteristic (getters, empty constructors). */
    private static long hash(Dex d, int insns, int units) {
        long h = 0xcbf29ce484222325L;
        int count = 0, end = insns + 2 * units;
        for (int o = insns; o < end; ) {
            int w = d.u16(o), op = w & 0xff;
            if (op == 0) { o += 2 * Math.max(1, d.length(o)); continue; }
            h = (h ^ norm(op)) * 0x100000001b3L;
            if (op >= 0x6e && op <= 0x72 || op >= 0x74 && op <= 0x78) {
                int m = d.u16(o + 2);
                String owner = d.methodOwner(m);
                // only Android / Java functions: their names cannot be changed by the malware author
                if (owner.startsWith("Landroid/") || owner.startsWith("Ljava/")) h = (h ^ d.methodRef(m).hashCode()) * 0x100000001b3L;
            }
            count++;
            o += 2 * Math.max(1, d.length(o));
        }
        return count >= 12 ? h | 1 : 0;
    }

    /** Variants of the same instruction (short / long form) count as one. */
    private static int norm(int op) {
        if (op >= 0x01 && op <= 0x09) return 0x01;
        if (op >= 0x12 && op <= 0x19) return 0x12;
        if (op == 0x1b) return 0x1a;
        if (op >= 0x28 && op <= 0x2a) return 0x28;
        if (op >= 0x74 && op <= 0x78) return op - 6;
        return op;
    }

    void add(long feature) {
        methods++;
        for (int i = 0; i < SIZE; i++) {
            long x = feature + 0x9E3779B97F4A7C15L * (i + 1);
            x = (x ^ (x >>> 30)) * 0xBF58476D1CE4E5B9L;
            x = (x ^ (x >>> 27)) * 0x94D049BB133111EBL;
            int v = (int) (x ^ (x >>> 31));
            if (Integer.compareUnsigned(v, mins[i]) < 0) mins[i] = v;
        }
    }

    /** 0..1: estimated share of common code. */
    double similarity(CodePrint o) {
        int same = 0;
        for (int i = 0; i < SIZE; i++) if (mins[i] == o.mins[i]) same++;
        return same / (double) SIZE;
    }

    // ------------------------------------------------------------------ text form: 1024 hex digits

    String hex() {
        StringBuilder b = new StringBuilder(SIZE * 8);
        for (int m : mins) { String h = Integer.toHexString(m); for (int i = h.length(); i < 8; i++) b.append('0'); b.append(h); }
        return b.toString();
    }

    static CodePrint parse(String hex) {
        if (hex == null || !hex.matches("[0-9a-f]{" + SIZE * 8 + "}")) return null;
        CodePrint p = new CodePrint();
        for (int i = 0; i < SIZE; i++) p.mins[i] = (int) Long.parseLong(hex.substring(8 * i, 8 * i + 8), 16);
        p.methods = MIN_METHODS;
        return p;
    }

    /** A list of known prints: "hex|name of the malware" per line. */
    static final class Book {
        private final List<CodePrint> prints = new ArrayList<CodePrint>();
        private final List<String> names = new ArrayList<String>();
        void load(InputStream in) throws IOException {
            BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
            for (String l; (l = r.readLine()) != null; ) {
                String[] f = l.trim().split("\\|", 2);
                CodePrint p = parse(f[0].trim());
                if (p != null) { prints.add(p); names.add(f.length > 1 ? f[1].trim() : "malware cunoscut"); }
            }
        }
        int size() { return prints.size(); }
        /** Best match at or above {@link #SIMILAR}, or null. */
        Match best(CodePrint p) {
            Match m = null;
            for (int i = 0; i < prints.size(); i++) {
                double s = prints.get(i).similarity(p);
                if (s >= SIMILAR && (m == null || s > m.score)) m = new Match(names.get(i), s);
            }
            return m;
        }
    }

    static final class Match {
        final String name; final double score;
        Match(String n, double s) { name = n; score = s; }
        int percent() { return (int) Math.round(score * 100); }
        boolean family() { return score >= SAME_FAMILY; }
    }
}
