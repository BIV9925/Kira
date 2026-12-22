package com.kira.mobile;

import java.util.ArrayList;
import java.util.List;

/**
 * 2.8.0: minimal, defensive reader for classes*.dex (Android's compiled code): which classes are really inside, and the
 * sequence of instructions of every method. Nothing is executed. All offsets come from the file, so every one is checked:
 * a damaged or hostile file gives fewer results, never a crash. Pure Java, tested offline.
 */
final class Dex {
    final byte[] b;
    private final int strings, stringsOff, types, typesOff, methods, methodsOff, classes, classesOff;

    private Dex(byte[] b) {
        this.b = b;
        strings = u32(0x38); stringsOff = u32(0x3C); types = u32(0x40); typesOff = u32(0x44);
        methods = u32(0x58); methodsOff = u32(0x5C); classes = u32(0x60); classesOff = u32(0x64);
    }

    static boolean isDex(byte[] h, int n) { return n >= 4 && h[0] == 'd' && h[1] == 'e' && h[2] == 'x' && h[3] == '\n'; }

    /** Null when the bytes are not a readable dex file. */
    static Dex open(byte[] b) {
        if (b == null || b.length < 0x70 || !isDex(b, b.length)) return null;
        Dex d = new Dex(b);
        return d.table(d.stringsOff, d.strings, 4) && d.table(d.typesOff, d.types, 4) && d.table(d.methodsOff, d.methods, 8)
            && d.table(d.classesOff, d.classes, 32) ? d : null;
    }

    private boolean table(int off, int count, int size) { return count >= 0 && off >= 0 && (long) off + (long) count * size <= b.length; }

    int u16(int o) { return o < 0 || o + 2 > b.length ? 0 : (b[o] & 0xff) | (b[o + 1] & 0xff) << 8; }
    int u32(int o) { return o < 0 || o + 4 > b.length ? 0 : (b[o] & 0xff) | (b[o + 1] & 0xff) << 8 | (b[o + 2] & 0xff) << 16 | (b[o + 3] & 0xff) << 24; }

    int classCount() { return classes; }

    /** "Lcom/example/Main;" of class definition i, or "". */
    String className(int i) { return typeName(u32(classesOff + 32 * i)); }

    String typeName(int t) { return t < 0 || t >= types ? "" : string(u32(typesOff + 4 * t)); }

    String string(int idx) {
        if (idx < 0 || idx >= strings) return "";
        int p = u32(stringsOff + 4 * idx);
        if (p < 0 || p >= b.length) return "";
        while (p < b.length && (b[p] & 0x80) != 0) p++;   // uleb128 length
        p++;
        StringBuilder s = new StringBuilder();
        while (p < b.length && b[p] != 0 && s.length() < 512) s.append((char) (b[p++] & 0xff));
        return s.toString();
    }

    /** Names of the classes DEFINED here, as Java names ("com.example.Main"). */
    List<String> definedClasses() {
        List<String> out = new ArrayList<String>(classes);
        for (int i = 0; i < classes; i++) {
            String n = className(i);
            if (n.length() > 2 && n.charAt(0) == 'L') out.add(n.substring(1, n.length() - 1).replace('/', '.'));
        }
        return out;
    }

    interface MethodVisitor { void method(int codeOff, int insnsOff, int units); }

    /** Visits the code of every method of class definition i. */
    void methods(int i, MethodVisitor v) {
        int p = u32(classesOff + 32 * i + 24);
        if (p <= 0 || p >= b.length) return;
        int[] at = {p};
        int sf = uleb(at), inf = uleb(at), dm = uleb(at), vm = uleb(at);
        if (sf < 0 || inf < 0 || dm < 0 || vm < 0 || (long) sf + inf + dm + vm > b.length) return;
        for (long k = 0; k < (long) sf + inf; k++) { uleb(at); uleb(at); }
        for (long k = 0; k < (long) dm + vm; k++) {
            if (at[0] >= b.length) return;
            uleb(at); uleb(at);
            int code = uleb(at);
            if (code <= 0 || (long) code + 16 > b.length) continue;
            int units = u32(code + 12);
            if (units <= 0 || (long) code + 16 + 2L * units > b.length) continue;
            v.method(code, code + 16, units);
        }
    }

    private int uleb(int[] at) {
        int r = 0;
        for (int s = 0; s < 35 && at[0] < b.length; s += 7) {
            int x = b[at[0]++] & 0xff;
            r |= (x & 0x7f) << s;
            if ((x & 0x80) == 0) return r;
        }
        return r;
    }

    /** "Landroid/telephony/SmsManager;->sendTextMessage" for a method index, or "". */
    String methodRef(int idx) {
        if (idx < 0 || idx >= methods) return "";
        return methodOwner(idx) + "->" + string(u32(methodsOff + 8 * idx + 4));
    }

    String methodOwner(int idx) { return idx < 0 || idx >= methods ? "" : typeName(u16(methodsOff + 8 * idx)); }

    // ------------------------------------------------------------------ instruction lengths (Dalvik bytecode format)

    private static final byte[] LEN = new byte[256];
    private static void len(int from, int to, int n) { for (int i = from; i <= to; i++) LEN[i] = (byte) n; }
    static {
        len(0x00, 0xff, 1);
        LEN[0x02] = 2; LEN[0x03] = 3; LEN[0x05] = 2; LEN[0x06] = 3; LEN[0x08] = 2; LEN[0x09] = 3;
        LEN[0x13] = 2; LEN[0x14] = 3; LEN[0x15] = 2; LEN[0x16] = 2; LEN[0x17] = 3; LEN[0x18] = 5; LEN[0x19] = 2; LEN[0x1a] = 2; LEN[0x1b] = 3; LEN[0x1c] = 2;
        LEN[0x1f] = 2; LEN[0x20] = 2; LEN[0x22] = 2; LEN[0x23] = 2; len(0x24, 0x26, 3); LEN[0x29] = 2; len(0x2a, 0x2c, 3);
        len(0x2d, 0x3d, 2); len(0x44, 0x6d, 2); len(0x6e, 0x72, 3); len(0x74, 0x78, 3); len(0x90, 0xaf, 2); len(0xd0, 0xe2, 2);
        LEN[0xfa] = 4; LEN[0xfb] = 4; LEN[0xfc] = 3; LEN[0xfd] = 3; LEN[0xfe] = 2; LEN[0xff] = 2;
    }

    /** Length in 16-bit units of the instruction at offset o (includes the switch / array data tables). */
    int length(int o) {
        int w = u16(o), op = w & 0xff;
        if (op == 0 && w != 0) {
            long n;
            if (w == 0x0100) n = 4L + 2L * u16(o + 2);
            else if (w == 0x0200) n = 2L + 4L * u16(o + 2);
            else if (w == 0x0300) n = 4L + ((u32(o + 4) & 0xffffffffL) * u16(o + 2) + 1) / 2;
            else n = 1;
            return n > b.length ? b.length : (int) n;
        }
        return LEN[op];
    }
}
