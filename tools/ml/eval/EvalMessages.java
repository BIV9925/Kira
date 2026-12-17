package com.kira.mobile;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** Measures the message analysis on held-out data: rules only, model only, and both together (what the app does). */
public class EvalMessages {
    public static void main(String[] a) throws Exception {
        File assets = new File(a[0]);
        LinkAnalyzer rules = new LinkAnalyzer(assets, false), both = new LinkAnalyzer(assets, true);
        TextModel model;
        try (InputStream in = new BufferedInputStream(new FileInputStream(new File(assets, "ml/kira_text.bin")))) { model = new TextModel(in); }
        boolean showMiss = a.length > 2;
        Map<String, int[]> st = new TreeMap<String, int[]>();   // per source: n, susRules, susBoth, attBoth, susModel, alarmsBothAny
        BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(a[1]), StandardCharsets.UTF_8));
        String line; long t0 = System.nanoTime(); int count = 0;
        while ((line = r.readLine()) != null) {
            String[] p = line.split("\t", 3);
            int label = Integer.parseInt(p[0]); String src = p[1] + (label == 1 ? " [fraudă]" : " [normal]");
            String text = p[2].replace("\\n", "\n").replace("\\\\", "\\");
            int links = LinkAnalyzer.extractUrls(text).size();
            Verdict vr = rules.analyzeMessage(text, links), vb = both.analyzeMessage(text, links);
            TextModel.Result mr = model.score(text);
            count++;
            int[] s = st.computeIfAbsent(src, k -> new int[6]);
            s[0]++;
            if (vr.level == Verdict.Level.SUSPICIOUS) s[1]++;
            if (vb.level == Verdict.Level.SUSPICIOUS) s[2]++;
            if (vb.level != Verdict.Level.CLEAN && vb.riskScore >= 20) s[3]++;
            if (mr.used && mr.probability >= model.suspect) s[4]++;
            boolean wrong = label == 1 ? vb.level == Verdict.Level.CLEAN || vb.riskScore < 20 : vb.level == Verdict.Level.SUSPICIOUS;
            if (showMiss && wrong && (p[1].startsWith(a[2]))) System.out.println("  " + (label == 1 ? "RATAT " : "ALARMĂ ") + vb.levelText() + " " + vb.riskScore
                + " m=" + Math.round(mr.probability * 100) + " | " + text.replace("\n", " ").substring(0, Math.min(150, text.length())));
        }
        System.out.printf("%n%d mesaje, %.1f ms/mesaj (reguli + model)%n", count, (System.nanoTime() - t0) / 1e6 / count / 2);
        System.out.println("sursa                                         n   Suspect:reguli  Suspect:model  Suspect:ambele  Atenție+:ambele");
        for (Map.Entry<String, int[]> e : st.entrySet()) {
            int[] s = e.getValue();
            System.out.printf("%-42s %5d   %6.1f%%        %6.1f%%       %6.1f%%        %6.1f%%%n", e.getKey(), s[0], 100.0 * s[1] / s[0], 100.0 * s[4] / s[0], 100.0 * s[2] / s[0], 100.0 * s[3] / s[0]);
        }
    }
}
