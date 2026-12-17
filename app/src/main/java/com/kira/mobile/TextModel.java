package com.kira.mobile;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 2.5.0: Kira's offline text model ("model AI"), trained on tens of thousands of real fraud / spam and normal messages
 * in Romanian and English (tools/ml/, datasets listed in tools/ml/DATASETS.md).
 *
 * It does not understand language like a chatbot. It learned which words, word pairs and letter groups appear together
 * in fraud, and gives every new message a probability. It runs in plain Java, on the phone, in a few milliseconds:
 * nothing is sent anywhere. The rule engine (MessageEngine) explains "why"; the model catches fraud worded in a way
 * the rules did not expect.
 *
 * The text preparation MUST stay identical to tools/ml/kiraml.py (checked by tools/tests with ml_vectors.json).
 */
public final class TextModel {

    public static final class Result {
        /** 0..1 probability of fraud/spam, or -1 when the model was not used. */
        public final float probability;
        public final String language;   // ro, en, mixed, other, short
        public final boolean used;
        Result(float p, String lang, boolean used) { probability = p; language = lang; this.used = used; }
    }

    private final int bits, hidden, maxChars;
    public final float attention, suspect;
    private final float[] scale, b1, w2;
    private final float b2, linScale, linBias;
    private final byte[] w1;

    public TextModel(InputStream in) throws IOException {
        DataInputStream d = new DataInputStream(in);
        byte[] magic = new byte[8];
        d.readFully(magic);
        if (!"KIRAML1".equals(new String(magic, 0, 7, StandardCharsets.US_ASCII))) throw new IOException("model Kira invalid");
        ByteBuffer h = le(d, 20);
        bits = h.getInt(); hidden = h.getInt(); maxChars = h.getInt(); attention = h.getFloat(); suspect = h.getFloat();
        if (bits < 10 || bits > 24 || hidden < 0 || hidden > 256) throw new IOException("model Kira invalid");
        if (hidden > 0) {
            ByteBuffer p = le(d, 4 * (3 * hidden + 1));
            scale = new float[hidden]; b1 = new float[hidden]; w2 = new float[hidden];
            for (int i = 0; i < hidden; i++) scale[i] = p.getFloat();
            for (int i = 0; i < hidden; i++) b1[i] = p.getFloat();
            for (int i = 0; i < hidden; i++) w2[i] = p.getFloat();
            b2 = p.getFloat(); linScale = 0; linBias = 0;
        } else {
            ByteBuffer p = le(d, 8);
            linScale = p.getFloat(); linBias = p.getFloat(); scale = b1 = w2 = null; b2 = 0;
        }
        w1 = new byte[(1 << bits) * Math.max(1, hidden)];
        d.readFully(w1);
    }

    private static ByteBuffer le(DataInputStream d, int n) throws IOException {
        byte[] b = new byte[n]; d.readFully(b);
        return ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN);
    }

    public int sizeBytes() { return w1.length; }

    /** Fraud probability of a message; {@code used == false} for languages the model was not trained on. */
    public Result score(String text) {
        List<String> toks = normalize(text, maxChars);
        String lang = language(toks);
        if (lang.equals("other") || toks.size() < 3) return new Result(-1, lang, false);
        int[] f = features(toks, bits);
        if (f.length == 0) return new Result(-1, lang, false);
        float inv = (float) (1.0 / Math.sqrt(f.length));
        double z;
        if (hidden > 0) {
            float[] acc = new float[hidden];
            for (int idx : f) { int o = idx * hidden; for (int j = 0; j < hidden; j++) acc[j] += w1[o + j]; }
            z = b2;
            for (int j = 0; j < hidden; j++) { float a = acc[j] * scale[j] * inv + b1[j]; if (a > 0) z += a * w2[j]; }
        } else {
            long s = 0; for (int idx : f) s += w1[idx];
            z = s * linScale * inv + linBias;
        }
        return new Result((float) (1.0 / (1.0 + Math.exp(-z))), lang, true);
    }

    // ------------------------------------------------------------------ text preparation (same as kiraml.py)

    private static final String B = "(?<![a-z0-9])", E = "(?![a-z0-9])", NS = "[^ \\t\\n\\r\\f]";
    private static final String TLDS = "com|ro|net|org|info|biz|xyz|top|site|online|live|shop|store|link|click|ly|me|io|co|eu|uk|nl|de|fr|it|es|app|dev|cc|tk|ml|ga|cf|gq|"
        + "ru|cn|us|club|vip|icu|cyou|sbs|buzz|win|bid|pw|in|ws|gl|gd|to|su|page|support|services|help|cloud|world|today|life|pro|tech|fun|"
        + "space|website|work|bond|rest|mobi|asia|tv|md";
    private static final Pattern URL_RX = Pattern.compile(B + "(?:https?://|www\\.)" + NS + "+|" + B + "[a-z0-9][a-z0-9-]*(?:\\.[a-z0-9-]+)*\\.(?:" + TLDS + ")" + E + "(?:/" + NS + "*)?");
    private static final Pattern EMAIL_RX = Pattern.compile("[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,}");
    private static final Pattern MONEY_RX = Pattern.compile("[$€£] ?[0-9][0-9.,]*(?: ?(?:million|milion|milioane|mil|bn|billion|k|m)" + E + ")?|" + B
        + "[0-9][0-9.,]* ?(?:lei|ron|eur|euro|euros|usd|dollars|dollar|gbp|pounds|pound|\\$|€|£)" + E + "|" + B
        + "[0-9][0-9.,]* ?(?:million|milion|milioane|billion|miliarde)" + E);
    private static final Pattern IBAN_RX = Pattern.compile(B + "[a-z]{2}[0-9]{2}[a-z]{4}[0-9a-z]{8,24}" + E);
    private static final Pattern PHONE_RX = Pattern.compile("\\+?[0-9][0-9 \\-().]{7,}[0-9]");
    private static final Pattern DIGITS_RX = Pattern.compile("[0-9]+");
    private static final Pattern TOKEN_RX = Pattern.compile("[a-z0-9]+");
    private static final Pattern SPACES_RX = Pattern.compile("[\\u00a0\\u1680\\u2000-\\u200b\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff]");
    private static final Pattern MARKS = Pattern.compile("\\p{M}");

    static final Set<String> SPECIAL = new HashSet<String>(Arrays.asList("ziban", "zurl", "zemail", "zmoney", "zphone", "zn", "znn", "zcode", "zlong", "zexcl", "zquest", "zcaps"));
    private static final Set<String> RO_WORDS = new HashSet<String>(Arrays.asList((
        "si sa nu de la in cu pe ca este sunt dumneavoastra dvs va vă mai sau pentru ati ai fost care din un o ce cand acum "
        + "iti ti am avem aveti trebuie aici daca doar contul cont banii bani mesaj buna salut multumim multumesc te rog ne vom fi "
        + "lei astazi azi maine").split(" ")));
    private static final Set<String> EN_WORDS = new HashSet<String>(Arrays.asList((
        "the and you your to of is are for this that with have has be will from our we on at it please not "
        + "account money hi hello thanks thank dear can now here click reply today get just been an as by if was").split(" ")));

    static List<String> normalize(String text, int maxChars) {
        String s = text == null ? "" : text;
        int cps = s.codePointCount(0, s.length());
        if (cps > maxChars) s = s.substring(0, s.offsetByCodePoints(0, maxChars));
        int letters = 0, upper = 0;
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i); i += Character.charCount(cp);
            if (cp < 0x250 && Character.isLetter(cp)) { letters++; if (Character.isUpperCase(cp)) upper++; }
        }
        boolean caps = letters >= 12 && upper * 10 >= letters * 6;
        s = SPACES_RX.matcher(s.toLowerCase(Locale.ROOT)).replaceAll(" ");
        s = MARKS.matcher(Normalizer.normalize(s, Normalizer.Form.NFD)).replaceAll("");
        s = EMAIL_RX.matcher(s).replaceAll(" zemail ");
        s = URL_RX.matcher(s).replaceAll(" zurl ");
        s = IBAN_RX.matcher(s).replaceAll(" ziban ");
        s = MONEY_RX.matcher(s).replaceAll(" zmoney ");
        s = PHONE_RX.matcher(s).replaceAll(" zphone ");
        Matcher m = DIGITS_RX.matcher(s);
        StringBuffer b = new StringBuffer();
        while (m.find()) {
            int n = m.group().length();
            m.appendReplacement(b, n <= 2 ? " zn " : n <= 4 ? " znn " : n <= 8 ? " zcode " : " zlong ");
        }
        m.appendTail(b);
        s = b.toString().replace("!", " zexcl ").replace("?", " zquest ");
        List<String> toks = new ArrayList<String>();
        Matcher t = TOKEN_RX.matcher(s);
        while (t.find()) toks.add(t.group());
        if (caps) toks.add("zcaps");
        return toks;
    }

    static int fnv1a(String s) {
        int h = 0x811C9DC5;
        for (byte x : s.getBytes(StandardCharsets.UTF_8)) { h ^= (x & 0xff); h *= 0x01000193; }
        return h;
    }

    static int[] features(List<String> toks, int bits) {
        int mask = (1 << bits) - 1;
        java.util.TreeSet<Integer> out = new java.util.TreeSet<Integer>();
        String prev = "^";
        for (String t : toks) {
            out.add(fnv1a("w|" + t) & mask);
            out.add(fnv1a("b|" + prev + "|" + t) & mask);
            prev = t;
            if (t.length() >= 3 && !SPECIAL.contains(t)) {
                String w = "<" + t + ">";
                for (int n = 3; n <= 5; n++) for (int i = 0; i + n <= w.length(); i++) out.add(fnv1a("c|" + w.substring(i, i + n)) & mask);
            }
        }
        if (!toks.isEmpty()) out.add(fnv1a("b|" + prev + "|$") & mask);
        int[] r = new int[out.size()]; int i = 0;
        for (Integer x : out) r[i++] = x;
        return r;
    }

    static String language(List<String> toks) {
        int ro = 0, en = 0, words = 0;
        for (String t : toks) { if (RO_WORDS.contains(t)) ro++; if (EN_WORDS.contains(t)) en++; if (!SPECIAL.contains(t)) words++; }
        if (ro + en == 0) return words >= 4 ? "other" : "short";
        if ((ro + en) * 8 < words && words >= 12) return "other";
        if (ro >= en * 2 || (ro > en && ro >= 2)) return "ro";
        if (en >= ro * 2 || (en > ro && en >= 2)) return "en";
        return "mixed";
    }
}
