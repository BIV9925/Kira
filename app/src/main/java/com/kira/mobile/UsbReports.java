package com.kira.mobile;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * 2.8.0: reports of the checked USB sticks / SD cards (the last 10), each one with its own "Șterge raportul".
 * Only the threats of a medium that is STILL connected count on the home screen (FindingsStore "usb"): when the
 * card is taken out they leave it, and the report stays here. Before 2.8.0 they stayed as alerts forever.
 */
final class UsbReports {
    private UsbReports() {}
    private static final int KEEP = 10, MAX_FINDINGS = 300;

    static final class Report {
        String id, label = "", path, unchecked = "", old;
        long time;
        int scanned, threats, warnings, normal;
        boolean partial;
        final List<Verdict> findings = new ArrayList<Verdict>();
    }

    private static File file(Context c) { return new File(c.getApplicationContext().getFilesDir(), "usb_reports.json"); }

    /** Newest first. */
    static synchronized List<Report> list(Context c) {
        List<Report> out = new ArrayList<Report>();
        File f = file(c);
        if (!f.isFile()) return out;
        try (FileInputStream in = new FileInputStream(f)) {
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            byte[] buf = new byte[16384]; int n;
            while ((n = in.read(buf)) > 0) b.write(buf, 0, n);
            JSONArray a = new JSONArray(new String(b.toByteArray(), StandardCharsets.UTF_8));
            for (int i = 0; i < a.length(); i++) {
                JSONObject o = a.getJSONObject(i);
                Report r = new Report();
                r.id = o.optString("id"); r.label = o.optString("label"); r.path = o.isNull("path") ? null : o.optString("path", null);
                r.time = o.optLong("time"); r.unchecked = o.optString("unchecked"); r.old = o.isNull("old") ? null : o.optString("old", null);
                r.scanned = o.optInt("scanned"); r.threats = o.optInt("threats"); r.warnings = o.optInt("warnings"); r.normal = o.optInt("normal");
                r.partial = o.optBoolean("partial");
                JSONArray v = o.optJSONArray("findings");
                if (v != null) for (int k = 0; k < v.length(); k++) r.findings.add(Verdict.fromJson(v.getJSONObject(k)));
                out.add(r);
            }
        } catch (Exception ignored) {}
        return out;
    }

    private static void write(Context c, List<Report> l) {
        File f = file(c), tmp = new File(f.getPath() + ".tmp");
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            JSONArray a = new JSONArray();
            for (Report r : l) {
                JSONObject o = new JSONObject();
                o.put("id", r.id); o.put("label", r.label); o.put("path", r.path); o.put("time", r.time); o.put("unchecked", r.unchecked); o.put("old", r.old);
                o.put("scanned", r.scanned); o.put("threats", r.threats); o.put("warnings", r.warnings); o.put("normal", r.normal); o.put("partial", r.partial);
                JSONArray v = new JSONArray();
                for (int i = 0; i < r.findings.size() && i < MAX_FINDINGS; i++) v.put(r.findings.get(i).toJson());
                o.put("findings", v);
                a.put(o);
            }
            out.write(a.toString().getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) { tmp.delete(); return; }
        tmp.renameTo(f);
    }

    /** A new check of the same medium replaces its older report. */
    static synchronized void add(Context c, Report r, boolean alreadyRemoved) {
        List<Report> l = list(c);
        for (int i = l.size() - 1; i >= 0; i--) if (UsbHeuristics.sameMedium(r.path, l.get(i).path)) l.remove(i);
        r.id = Long.toHexString(System.nanoTime());
        // threats first, so that the limit never hides one
        java.util.Collections.sort(r.findings, (a, b) -> rank(b) != rank(a) ? rank(b) - rank(a) : b.riskScore - a.riskScore);
        l.add(0, r);
        while (l.size() > KEEP) l.remove(l.size() - 1);
        write(c, l);
        List<Verdict> now = new ArrayList<Verdict>();
        if (!alreadyRemoved) for (Verdict v : r.findings) if (v.isThreat()) now.add(v);
        FindingsStore.save(c, "usb", now);
        Prefs.of(c).edit().putString("usb_current", alreadyRemoved ? null : r.path == null ? "" : r.path).apply();
    }

    private static int rank(Verdict v) { return v.level == Verdict.Level.ERROR ? 0 : v.level.ordinal() + 1; }

    static synchronized Report get(Context c, String id) {
        for (Report r : list(c)) if (r.id.equals(id)) return r;
        return null;
    }

    static synchronized void delete(Context c, String id) {
        List<Report> l = list(c);
        for (int i = l.size() - 1; i >= 0; i--) if (l.get(i).id.equals(id)) {
            String p = l.get(i).path == null ? "" : l.get(i).path;
            if (p.equals(Prefs.of(c).getString("usb_current", null))) clearCurrent(c);
            l.remove(i);
        }
        write(c, l);
    }

    /** 3.0.0: this file was isolated or deleted. @return true when a report changed */
    static synchronized boolean forget(Context c, String uri) {
        List<Report> l = list(c);
        boolean changed = false;
        for (Report r : l) for (int i = r.findings.size() - 1; i >= 0; i--) {
            Verdict v = r.findings.get(i);
            if (!uri.equals(v.uri)) continue;
            r.findings.remove(i); changed = true;
            if (v.isThreat()) r.threats = Math.max(0, r.threats - 1); else if (v.level == Verdict.Level.INFO) r.warnings = Math.max(0, r.warnings - 1);
        }
        if (changed) write(c, l);
        return changed;
    }

    private static void clearCurrent(Context c) {
        FindingsStore.save(c, "usb", new ArrayList<Verdict>());
        Prefs.of(c).edit().remove("usb_current").apply();
        if (!ScanEngine.USB.running) { ScanEngine.USB.clear(); ScanEngine.USB.summary = null; }
    }

    /** The system said that the medium at this path was taken out. */
    static synchronized void removed(Context c, String path) {
        String cur = Prefs.of(c).getString("usb_current", null);
        if (cur == null || cur.isEmpty() || path == null || UsbHeuristics.sameMedium(cur, path)) clearCurrent(c);
    }

    /** The medium of a report is connected now. */
    static boolean connected(Context c, String path) {
        for (UsbGuard.Medium m : UsbGuard.mounted(c))
            if (UsbHeuristics.sameMedium(path, m.uuid) || m.dir != null && UsbHeuristics.sameMedium(path, m.dir.getPath())) return true;
        return false;
    }

    /** When Kira opens: moves the report of older versions into the list and drops the alerts of a medium that is gone. */
    static synchronized void sync(Context c) {
        String old = Prefs.of(c).getString("usb_summary", "");
        if (!old.isEmpty()) {
            Report r = new Report();
            int a = old.indexOf('„'), b = old.indexOf('”');
            r.label = a >= 0 && b > a ? old.substring(a + 1, b) : "Mediu extern";
            r.old = old;
            r.findings.addAll(FindingsStore.load(c, "usb"));
            for (Verdict v : r.findings) { if (v.isThreat()) r.threats++; else if (v.level == Verdict.Level.INFO) r.warnings++; }
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("(\\d+) fișiere verificate").matcher(old);
            if (m.find()) r.scanned = Integer.parseInt(m.group(1));
            r.partial = old.contains("PARȚIALĂ") || old.contains("parțial");
            Prefs.of(c).edit().remove("usb_summary").apply();
            add(c, r, true);
            return;
        }
        if (ScanEngine.USB.running) return;
        String cur = Prefs.of(c).getString("usb_current", null);
        if (cur != null ? cur.isEmpty() || !connected(c, cur) : !FindingsStore.load(c, "usb").isEmpty()) clearCurrent(c);
    }
}
