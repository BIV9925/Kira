package com.kira.mobile;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.ArrayList;
import java.util.List;

/** Phone health score (0-100) with a plain-language breakdown. */
final class HealthScore {
    int score = 100;
    final List<String> lines = new ArrayList<String>();

    static HealthScore compute(Context c) {
        HealthScore h = new HealthScore();
        SharedPreferences p = Prefs.of(c);
        int malware = 0, suspicious = 0, info = 0;
        for (Verdict v : FindingsStore.all(c)) {
            if (v.level == Verdict.Level.MALWARE) malware++;
            else if (v.level == Verdict.Level.SUSPICIOUS) suspicious++;
            else if (v.level == Verdict.Level.INFO) info++;
        }
        if (malware > 0) h.minus(Math.min(70, 35 * malware), malware + " amenințări grave (malware)");
        if (suspicious > 0) h.minus(Math.min(40, 15 * suspicious), suspicious + " elemente suspecte");
        if (info > 0) h.minus(Math.min(10, 2 * info), info + " elemente de urmărit");
        long last = p.getLong("last_scan", 0);
        long day = 24L * 3600 * 1000, now = System.currentTimeMillis();
        if (last == 0) h.minus(15, "Nicio scanare completă a aplicațiilor încă");
        else if (now - last > 7 * day) h.minus(10, "Ultima scanare e mai veche de 7 zile");
        long dbAge = p.getLong("db_updated_at", 0);
        if (dbAge == 0) dbAge = BuildInfo.lastUpdate(c);
        if (dbAge > 0 && now - dbAge > 30 * day) h.minus(10, "Baza de semnături nu a fost actualizată de peste 30 de zile");
        if (!p.getBoolean("web_filter", false)) h.minus(5, "Filtrul web (blocarea site-urilor periculoase) este oprit");
        if (h.lines.isEmpty()) h.lines.add("✓ Totul arată bine.");
        h.score = Math.max(0, h.score);
        return h;
    }

    private void minus(int points, String why) { score -= points; lines.add("−" + points + "  " + why); }
}
