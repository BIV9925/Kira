package com.kira.mobile;

import android.content.Context;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.Switch;
import android.widget.TextView;

/** Minimal programmatic UI kit (no XML layouts, no support libraries). */
final class Ui {
    static final int BG = Color.parseColor("#0B0B0F");
    static final int CARD = Color.parseColor("#17171E");
    static final int CARD2 = Color.parseColor("#20202A");
    static final int ACCENT = Color.parseColor("#E0313B");
    static final int TEXT = Color.parseColor("#F2F2F5");
    static final int MUTED = Color.parseColor("#9A9AA6");
    static final int GREEN = Color.parseColor("#34C77B");
    static final int AMBER = Color.parseColor("#F5A524");
    static final int RED = Color.parseColor("#FF4D57");

    private final Context c;
    Ui(Context c) { this.c = c; }

    int dp(int v) { return Math.round(v * c.getResources().getDisplayMetrics().density); }

    static int levelColor(Verdict.Level l) {
        switch (l) {
            case MALWARE: return RED;
            case SUSPICIOUS: return AMBER;
            case INFO: return Color.parseColor("#7AA7FF");
            case ERROR: return MUTED;
            default: return GREEN;
        }
    }

    LinearLayout column() {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    LinearLayout card() {
        LinearLayout l = column();
        GradientDrawable g = new GradientDrawable();
        g.setColor(CARD); g.setCornerRadius(dp(16));
        l.setBackground(g);
        l.setPadding(dp(16), dp(14), dp(16), dp(14));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(0, 0, 0, dp(12));
        l.setLayoutParams(lp);
        return l;
    }

    LinearLayout row() {
        LinearLayout l = new LinearLayout(c);
        l.setOrientation(LinearLayout.HORIZONTAL);
        l.setGravity(Gravity.CENTER_VERTICAL);
        return l;
    }

    TextView title(String s) { TextView t = text(s, 20, TEXT); t.setTypeface(Typeface.DEFAULT_BOLD); return t; }
    TextView heading(String s) { TextView t = text(s, 16, TEXT); t.setTypeface(Typeface.DEFAULT_BOLD); t.setPadding(0, 0, 0, dp(6)); return t; }
    TextView body(String s) { return text(s, 14, TEXT); }
    TextView muted(String s) { return text(s, 13, MUTED); }

    TextView text(String s, int sp, int color) {
        TextView t = new TextView(c);
        t.setText(s); t.setTextSize(sp); t.setTextColor(color);
        t.setLineSpacing(0, 1.15f);
        return t;
    }

    Button button(String s, boolean primary, View.OnClickListener l) {
        Button b = new Button(c);
        b.setText(s); b.setAllCaps(false); b.setTextSize(15);
        b.setTextColor(primary ? Color.WHITE : TEXT);
        GradientDrawable g = new GradientDrawable();
        g.setColor(primary ? ACCENT : CARD2); g.setCornerRadius(dp(12));
        b.setBackground(g);
        b.setPadding(dp(14), dp(10), dp(14), dp(10));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(0, dp(6), 0, dp(4));
        b.setLayoutParams(lp);
        b.setOnClickListener(l);
        return b;
    }

    Switch toggle(String s, boolean on) {
        Switch sw = new Switch(c);
        sw.setText(s); sw.setTextColor(TEXT); sw.setTextSize(15); sw.setChecked(on);
        sw.setPadding(0, dp(8), 0, dp(8));
        return sw;
    }

    EditText input(String hint, boolean multiline, boolean secret) {
        EditText e = new EditText(c);
        e.setHint(hint); e.setHintTextColor(MUTED); e.setTextColor(TEXT); e.setTextSize(15);
        GradientDrawable g = new GradientDrawable();
        g.setColor(CARD2); g.setCornerRadius(dp(10));
        e.setBackground(g);
        e.setPadding(dp(12), dp(10), dp(12), dp(10));
        if (multiline) { e.setMinLines(3); e.setGravity(Gravity.TOP | Gravity.START); }
        else e.setSingleLine(true);
        if (secret) e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        return e;
    }

    ProgressBar progress() {
        ProgressBar p = new ProgressBar(c, null, android.R.attr.progressBarStyleHorizontal);
        p.setIndeterminate(true);
        p.setVisibility(View.GONE);
        return p;
    }

    View space(int h) { View v = new View(c); v.setLayoutParams(new LinearLayout.LayoutParams(1, dp(h))); return v; }

    static int scoreColor(int score) { return score >= 80 ? GREEN : score >= 55 ? AMBER : RED; }

    /** Card whose body opens/closes when the header (with an arrow) is tapped. */
    LinearLayout collapsible(String title, String summary, final View body, boolean open) {
        LinearLayout c = card();
        LinearLayout head = row();
        LinearLayout texts = column();
        texts.addView(heading(title));
        final TextView sum = muted(summary);
        texts.addView(sum);
        head.addView(texts, new LinearLayout.LayoutParams(0, -2, 1f));
        final TextView arrow = text(open ? "▾" : "▸", 22, MUTED);
        arrow.setPadding(dp(12), 0, 0, 0);
        head.addView(arrow);
        c.addView(head);
        body.setVisibility(open ? View.VISIBLE : View.GONE);
        body.setPadding(0, dp(10), 0, 0);
        c.addView(body);
        head.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                boolean show = body.getVisibility() != View.VISIBLE;
                body.setVisibility(show ? View.VISIBLE : View.GONE);
                arrow.setText(show ? "▾" : "▸");
            }
        });
        return c;
    }

    /** Big score tile: animated arc gauge + label, tappable. pending = still being calculated. */
    LinearLayout scoreTile(String label, int score, String hint, boolean pending, View.OnClickListener l) {
        LinearLayout t = card();
        t.setGravity(Gravity.CENTER_HORIZONTAL);
        t.setPadding(dp(10), dp(14), dp(10), dp(14));
        int col = pending ? MUTED : ScoreRing.colorFor(score);
        GradientDrawable g = new GradientDrawable();
        g.setColor(CARD); g.setCornerRadius(dp(18));
        g.setStroke(dp(1), Color.argb(110, Color.red(col), Color.green(col), Color.blue(col)));
        t.setBackground(g);
        t.addView(new ScoreRing(c, label, score, pending), new LinearLayout.LayoutParams(-1, -2));
        TextView lb = text(label, 14, TEXT); lb.setGravity(Gravity.CENTER); lb.setTypeface(Typeface.DEFAULT_BOLD);
        lb.setPadding(0, dp(2), 0, 0);
        t.addView(lb);
        TextView h = muted(hint); h.setGravity(Gravity.CENTER); h.setTextSize(12);
        t.addView(h);
        t.setOnClickListener(l);
        return t;
    }

    /** Pill-shaped tappable status line. */
    TextView chip(String s, int color, View.OnClickListener l) {
        TextView t = text(s, 15, color);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        GradientDrawable g = new GradientDrawable();
        g.setColor(CARD2); g.setCornerRadius(dp(20)); g.setStroke(dp(1), color);
        t.setBackground(g);
        t.setPadding(dp(14), dp(8), dp(14), dp(8));
        if (l != null) t.setOnClickListener(l);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-2, -2);
        lp.setMargins(0, dp(6), 0, dp(6));
        t.setLayoutParams(lp);
        return t;
    }

    /** Small coloured result row: level badge + title + first reason. */
    LinearLayout verdictRow(Verdict v, View.OnClickListener onClick) {
        LinearLayout box = card();
        GradientDrawable g = new GradientDrawable();
        g.setColor(CARD); g.setCornerRadius(dp(14)); g.setStroke(dp(1), levelColor(v.level));
        box.setBackground(g);
        TextView badge = text(v.plainHeadline().toUpperCase(), 12, levelColor(v.level));
        badge.setTypeface(Typeface.DEFAULT_BOLD);
        box.addView(badge);
        TextView t = text(v.target, 15, TEXT); t.setTypeface(Typeface.DEFAULT_BOLD);
        box.addView(t);
        if (v.detail != null && !v.detail.isEmpty()) box.addView(muted(v.detail));
        // 2.6.0: one short sentence instead of the whole first reason; details open on tap
        String sum = v.plainSummary();
        if (!sum.isEmpty()) { TextView r = body(sum); r.setPadding(0, dp(4), 0, 0); box.addView(r); }
        if (v.aiNote != null) { TextView a = muted(v.aiNote); a.setPadding(0, dp(2), 0, 0); box.addView(a); }
        for (Verdict.Item n : v.notes) if (n.tone >= 2) { TextView a = text(n.icon + "  " + n.title, 13, AMBER); a.setPadding(0, dp(2), 0, 0); box.addView(a); }
        if (onClick != null) { TextView more = muted("Apasă pentru detalii ›"); more.setTextSize(12); more.setPadding(0, dp(4), 0, 0); box.addView(more); }
        if (onClick != null) box.setOnClickListener(onClick);
        return box;
    }
}
