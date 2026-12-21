package com.kira.mobile;

import android.content.Context;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.Gravity;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.util.List;

/**
 * 2.6.0: the simple result view used everywhere (apps, files, links, messages).
 * Plain verdict first, one sentence why, then short rows (icon + name + state); a row opens its explanation when tapped.
 * Technical details stay one tap away ("Detalii tehnice"), open by default in Kira Pro.
 */
final class ResultUi {
    private final Context c;
    private final Ui ui;

    ResultUi(Context c, Ui ui) { this.c = c; this.ui = ui; }

    /** Scrollable view for a dialog: verdict, rows, details and any extra views (buttons) at the end. */
    ScrollView dialogView(Verdict v, boolean pro, View... extra) {
        ScrollView sv = new ScrollView(c);
        LinearLayout col = content(v, pro);
        for (View x : extra) if (x != null) col.addView(x);
        sv.addView(col);
        return sv;
    }

    LinearLayout content(Verdict v, boolean pro) {
        LinearLayout col = ui.column();
        col.setPadding(ui.dp(20), ui.dp(18), ui.dp(20), ui.dp(8));
        int color = Ui.levelColor(v.level);

        // 1. the verdict in plain words, with a big symbol
        LinearLayout head = ui.row();
        TextView sym = ui.text(symbol(v), 22, color);
        sym.setTypeface(Typeface.DEFAULT_BOLD);
        sym.setGravity(Gravity.CENTER);
        GradientDrawable g = new GradientDrawable();
        g.setShape(GradientDrawable.OVAL);
        g.setColor(Color.argb(45, Color.red(color), Color.green(color), Color.blue(color)));
        sym.setBackground(g);
        head.addView(sym, new LinearLayout.LayoutParams(ui.dp(44), ui.dp(44)));
        TextView hl = ui.text(v.plainHeadline(), 20, color);
        hl.setTypeface(Typeface.DEFAULT_BOLD);
        hl.setPadding(ui.dp(12), 0, 0, 0);
        head.addView(hl, new LinearLayout.LayoutParams(0, -2, 1f));
        col.addView(head);

        // 2. what was checked
        TextView name = ui.text(v.target, 15, Ui.TEXT);
        name.setTypeface(Typeface.DEFAULT_BOLD);
        name.setPadding(0, ui.dp(12), 0, 0);
        col.addView(name);
        if (v.detail != null && !v.detail.isEmpty() && !"message".equals(v.kind)) col.addView(ui.muted(v.detail));

        // 3. one sentence why
        String sum = v.plainSummary();
        if (!sum.isEmpty()) { TextView s = ui.body(sum); s.setPadding(0, ui.dp(8), 0, 0); col.addView(s); }

        // 4. short notes: privacy (apps), AI model (messages)
        if (!v.notes.isEmpty() || v.aiNote != null) col.addView(ui.space(6));
        for (Verdict.Item n : v.notes) col.addView(n.detail == null ? noteLine(n.icon, n.title, toneColor(n.tone)) : noteExpandable(n.icon, n.title, toneColor(n.tone), n.detail));
        if (v.aiNote != null) col.addView(noteLine("", v.aiNote, Ui.MUTED));

        // 5. compact rows (apps: what it can access)
        if (!v.items.isEmpty()) {
            int on = 0; for (Verdict.Item i : v.items) if (i.on) on++;
            boolean archive = !v.items.isEmpty() && "cerută".equals(v.items.get(0).state.replace("⚠ ", ""));
            col.addView(section("Ce poate accesa", archive ? v.items.size() + " permisiuni sensibile cerute"
                : on + " din " + v.items.size() + " permise · apasă pe una pentru detalii"));
            for (Verdict.Item i : v.items) col.addView(row(i.icon, i.title, i.state, stateColor(i), i.detail));
        }

        // 6. the other reasons, one line each
        List<String> rs = v.reasons;
        if (rs.size() > 1 || (rs.size() == 1 && !Verdict.firstSentence(rs.get(0), 170).equals(rs.get(0)))) {
            col.addView(section("De ce", rs.size() == 1 ? "apasă pentru tot textul" : rs.size() + " motive · apasă pentru tot textul"));
            for (String r : rs) {
                String first = Verdict.firstSentence(r, 110);
                col.addView(row(reasonIcon(v), first, "", Ui.MUTED, first.equals(r) ? null : r));
            }
        }

        // 7. everything else (the classic full report), one tap away; open in Kira Pro
        TextView full = ui.text(v.report(), 13, Ui.MUTED);
        full.setTextIsSelectable(true);
        col.addView(ui.space(8));
        col.addView(ui.collapsible("Detalii tehnice", pro ? "Kira Pro: raportul complet" : "SHA-256, surse, raportul complet", full, pro));
        return col;
    }

    static String symbol(Verdict v) {
        switch (v.level) {
            case MALWARE: return "✕";
            case SUSPICIOUS: case INFO: return "!";
            case ERROR: return "?";
            default: return v.limited || v.status != Verdict.Status.FULL ? "~" : "✓";
        }
    }

    private static String reasonIcon(Verdict v) {
        return v.level == Verdict.Level.CLEAN ? "•" : v.level == Verdict.Level.MALWARE ? "✕" : "!";
    }

    static int toneColor(int tone) {
        switch (tone) {
            case 3: return Ui.RED;
            case 2: return Ui.AMBER;
            case 1: return Color.parseColor("#7AA7FF");
            default: return Ui.GREEN;
        }
    }

    private static int stateColor(Verdict.Item i) {
        if (i.tone >= 2) return Ui.AMBER;
        return i.on ? Ui.TEXT : Ui.MUTED;
    }

    private View section(String title, String sub) {
        LinearLayout l = ui.column();
        l.setPadding(0, ui.dp(16), 0, ui.dp(4));
        TextView t = ui.text(title, 15, Ui.TEXT); t.setTypeface(Typeface.DEFAULT_BOLD);
        l.addView(t);
        if (sub != null) { TextView s = ui.muted(sub); s.setTextSize(12); l.addView(s); }
        return l;
    }

    private View noteLine(String icon, String text, int color) {
        TextView t = ui.text((icon == null || icon.isEmpty() ? "" : icon + "  ") + text, 14, color);
        t.setPadding(0, ui.dp(3), 0, ui.dp(3));
        return t;
    }

    /** 2.6.1: a note whose complete list (e.g. every tracker) opens and closes with the arrow. */
    private View noteExpandable(String icon, String text, int color, final String detail) {
        LinearLayout box = ui.column();
        box.setPadding(0, ui.dp(3), 0, ui.dp(3));
        LinearLayout top = ui.row();
        TextView t = ui.text((icon == null || icon.isEmpty() ? "" : icon + "  ") + text, 14, color);
        top.addView(t, new LinearLayout.LayoutParams(0, -2, 1f));
        final TextView arrow = ui.text("▸", 20, color);
        arrow.setPadding(ui.dp(8), 0, 0, 0);
        top.addView(arrow);
        box.addView(top);
        final TextView d = ui.text(detail, 13, Ui.TEXT);
        d.setPadding(ui.dp(30), ui.dp(6), 0, ui.dp(4));
        d.setVisibility(View.GONE);
        box.addView(d);
        box.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View x) {
                boolean open = d.getVisibility() != View.VISIBLE;
                d.setVisibility(open ? View.VISIBLE : View.GONE);
                arrow.setText(open ? "▾" : "▸");
            }
        });
        return box;
    }

    /** One compact row; the explanation opens and closes when the row is tapped. */
    View row(String icon, String title, String state, int stateColor, final String detail) {
        final LinearLayout box = ui.column();
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Ui.CARD2); bg.setCornerRadius(ui.dp(10));
        box.setBackground(bg);
        box.setPadding(ui.dp(12), ui.dp(9), ui.dp(12), ui.dp(9));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(0, ui.dp(3), 0, ui.dp(3));
        box.setLayoutParams(lp);
        LinearLayout top = ui.row();
        if (icon != null && !icon.isEmpty()) {
            TextView ic = ui.text(icon, 16, Ui.TEXT);
            ic.setGravity(Gravity.CENTER);
            top.addView(ic, new LinearLayout.LayoutParams(ui.dp(28), -2));
        }
        TextView t = ui.text(title, 14, Ui.TEXT);
        t.setPadding(ui.dp(4), 0, ui.dp(8), 0);
        top.addView(t, new LinearLayout.LayoutParams(0, -2, 1f));
        if (state != null && !state.isEmpty()) {
            TextView st = ui.text(state, 13, stateColor);
            if (stateColor == Ui.TEXT || stateColor == Ui.AMBER) st.setTypeface(Typeface.DEFAULT_BOLD);
            top.addView(st);
        }
        final TextView arrow = ui.text(detail == null ? "" : "›", 18, Ui.MUTED);
        arrow.setPadding(ui.dp(8), 0, 0, 0);
        top.addView(arrow);
        box.addView(top);
        if (detail != null) {
            final TextView d = ui.text(detail, 13, Ui.MUTED);
            d.setPadding(ui.dp(32), ui.dp(6), 0, ui.dp(2));
            d.setVisibility(View.GONE);
            box.addView(d);
            box.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View x) {
                    boolean open = d.getVisibility() != View.VISIBLE;
                    d.setVisibility(open ? View.VISIBLE : View.GONE);
                    arrow.setText(open ? "⌄" : "›");
                }
            });
        }
        return box;
    }
}
