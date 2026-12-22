package com.kira.mobile;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.pdf.PdfDocument;
import android.text.Layout;
import android.text.StaticLayout;
import android.text.TextPaint;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 2.6.0 Kira Pro (free): the complete report of one app. Everything the simple view hides: every permission with what is
 * normal for this kind of app, trackers in the code, network use (bytes, background, night, domains), the AI model score
 * with its measured accuracy, hashes, certificate, install source. Exported as a text file or a PDF. Built on the phone.
 */
final class ProReport {
    private ProReport() {}

    static final int DAYS = 7;

    /** Builds the report text ("## Titlu" lines start sections). Runs on a worker thread. */
    static String build(Context c, Verdict v, PackageInfo p) {
        StringBuilder b = new StringBuilder();
        b.append("Raport Kira Pro — ").append(v.target).append('\n');
        b.append("Creat la ").append(new SimpleDateFormat("dd.MM.yyyy HH:mm", Locale.ROOT).format(new Date()))
            .append(" de Kira ").append(BuildInfo.versionName(c)).append(", offline, pe telefon.\n\n");

        b.append("## Rezumat\n");
        b.append("Verdict: ").append(v.plainHeadline()).append(" (").append(v.levelText()).append(", risc ").append(v.riskScore).append("/100)\n");
        String why = v.plainSummary();
        if (!why.isEmpty()) b.append(why).append('\n');
        for (Verdict.Item n : v.notes) b.append(n.icon).append(' ').append(n.title).append('\n');
        if (v.appType != null) b.append("Tip ghicit: ").append(v.appType).append('\n');
        if (v.reasons.size() > 1) { b.append("Toate motivele:\n"); for (String r : v.reasons) b.append("• ").append(r).append('\n'); }

        if (p != null && p.applicationInfo != null) {
            int uid = p.applicationInfo.uid;
            b.append("\n## Rețea (ce a trimis și unde)\n");
            if (NetworkUsage.hasAccess(c)) b.append(NetworkUsage.text(NetworkUsage.forUid(c, uid, DAYS), DAYS)).append('\n');
            else b.append("Pentru cantitatea de date trimise, dă-i lui Kira „Acces la datele de utilizare” din Setări › Kira Pro.\n");
            b.append(domains(c, uid));
        }
        if (v.pro != null) b.append('\n').append(v.pro);
        b.append("\n## Cum s-a făcut analiza\n")
            .append("Totul a fost analizat pe telefon, fără internet: semnături malware, reguli de cod, urmăritori după numele claselor din cod, ")
            .append("permisiuni comparate cu tipul aplicației și un model AI antrenat pe permisiuni. Un urmăritor sau o permisiune sensibilă NU înseamnă ")
            .append("singure că aplicația e periculoasă; arată ce poate face și cu cine e construită să vorbească.\n");
        return b.toString();
    }

    /** Domains the app looked up while the web filter ran with per-app logging on. */
    private static String domains(Context c, int uid) {
        StringBuilder b = new StringBuilder();
        if (!Prefs.dnsPerApp(c)) {
            return "Domeniile cu care vorbește: pornește „Domenii per aplicație” din Setări › Kira Pro (merge doar cu filtrul web Kira pornit, nu în paralel cu NordVPN).\n";
        }
        List<DnsLog.Entry> l = DnsLog.get(c).forUid(uid);
        if (l.isEmpty()) return "Niciun domeniu înregistrat încă pentru această aplicație (jurnalul se umple cât timp filtrul web Kira e pornit).\n";
        TrackerDetector td = AppScanner.trackerDetector(c);
        KiraDatabase db = KiraDatabase.get(c);
        int trackers = 0, bad = 0;
        StringBuilder rows = new StringBuilder();
        int shown = 0;
        for (DnsLog.Entry e : l) {
            TrackerDetector.Tracker t = td.forDomain(e.domain), who = td.companyOf(e.domain);
            Set<String> cats = null;
            try { cats = db.domainCategories(e.domain); } catch (Exception ignored) {}
            boolean danger = cats != null && (cats.contains("threat") || cats.contains("scam"));
            if (t != null) trackers++;
            if (danger) bad++;
            if (shown++ < 60) {
                rows.append(danger ? "✕ " : t != null ? "🎯 " : "• ").append(e.domain).append("  ×").append(e.count);
                if (t != null) rows.append("  — ").append(t.name).append(" (").append(t.category).append(")");
                if (who != null && who.country != null) rows.append(t == null ? "  — " + who.company + ", " : ", ").append(who.country);
                if (danger) rows.append("  — PERICULOS");
                if (e.blocked > 0) rows.append("  [blocat de ").append(e.blocked).append(" ori]");
                rows.append('\n');
            }
        }
        b.append("Domenii contactate (ultimele 7 zile): ").append(l.size()).append(", dintre care ").append(trackers)
            .append(trackers == 1 ? " de reclame/analiză" : " de reclame/analiză").append(bad > 0 ? " și " + bad + " periculoase" : "").append(".\n");
        b.append(rows);
        if (l.size() > 60) b.append("… și încă ").append(l.size() - 60).append(".\n");
        return b.toString();
    }

    /** The report as collapsible cards, one per section; the first two open. */
    static View view(Context c, Ui ui, String text) {
        LinearLayout col = ui.column();
        col.setPadding(ui.dp(16), ui.dp(16), ui.dp(16), ui.dp(8));
        String[] parts = text.split("\n## ");
        TextView intro = ui.text(parts[0].trim(), 13, Ui.MUTED);
        col.addView(intro);
        col.addView(ui.space(8));
        for (int i = 1; i < parts.length; i++) {
            int nl = parts[i].indexOf('\n');
            String title = nl < 0 ? parts[i] : parts[i].substring(0, nl);
            String body = nl < 0 ? "" : parts[i].substring(nl + 1).trim();
            TextView t = ui.text(body, 13, Ui.TEXT);
            t.setTextIsSelectable(true);
            String first = body.isEmpty() ? "" : Verdict.firstSentence(body.split("\n")[0], 80);
            col.addView(ui.collapsible(title, first, t, i <= 2));
        }
        return col;
    }

    static void writeText(OutputStream out, String text) throws Exception {
        out.write(text.replace("\n## ", "\n\n=== ").getBytes(StandardCharsets.UTF_8));
    }

    /** Simple A4 PDF: the same text, wrapped, several pages. */
    static void writePdf(OutputStream out, String text) throws Exception {
        PdfDocument doc = new PdfDocument();
        int w = 595, h = 842, margin = 40;
        TextPaint paint = new TextPaint(Paint.ANTI_ALIAS_FLAG);
        paint.setTextSize(10f);
        paint.setColor(0xff000000);
        String body = text.replace("\n## ", "\n\n▌ ");
        StaticLayout layout = new StaticLayout(body, paint, w - 2 * margin, Layout.Alignment.ALIGN_NORMAL, 1.15f, 0f, false);
        int pageHeight = h - 2 * margin, line = 0, pageNo = 1;
        while (line < layout.getLineCount()) {
            PdfDocument.Page page = doc.startPage(new PdfDocument.PageInfo.Builder(w, h, pageNo++).create());
            Canvas cv = page.getCanvas();
            int top = layout.getLineTop(line), last = line;
            while (last < layout.getLineCount() && layout.getLineBottom(last) - top <= pageHeight) last++;
            if (last == line) last = line + 1;
            cv.save();
            cv.translate(margin, margin - top);
            cv.clipRect(0, top, w - 2 * margin, layout.getLineBottom(last - 1));
            layout.draw(cv);
            cv.restore();
            doc.finishPage(page);
            line = last;
        }
        doc.writeTo(out);
        doc.close();
    }
}
