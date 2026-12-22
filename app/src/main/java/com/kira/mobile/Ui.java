package com.kira.mobile;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.Build;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.Switch;
import android.widget.TextView;

/** Minimal programmatic UI kit (no XML layouts, no support libraries). */
final class Ui {
    static final int BG = Color.parseColor("#0B0B0F");
    static final int CARD = Color.parseColor("#17171E");
    static final int CARD2 = Color.parseColor("#24242E");
    static final int ACCENT = Color.parseColor("#E0313B");
    static final int TEXT = Color.parseColor("#F2F2F5");
    static final int MUTED = Color.parseColor("#A6A6B2");
    static final int GREEN = Color.parseColor("#5BD695");
    static final int AMBER = Color.parseColor("#F5A524");
    static final int RED = Color.parseColor("#FF8188");
    /** 2.8.0: filled buttons and switches (white text stays readable), selected tab, thin lines, icons, info window. */
    static final int FILL = Color.parseColor("#D92B36");
    static final int NAV_ON = Color.parseColor("#FF6A72");
    static final int LINE = Color.parseColor("#2A2A35");
    static final int ICON = Color.parseColor("#C9C9D2");
    static final int SHEET = Color.parseColor("#20202A");
    static final int BLUE = Color.parseColor("#7AA7FF");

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
        g.setColor(CARD); g.setCornerRadius(dp(18));
        l.setBackground(g);
        l.setPadding(dp(16), dp(16), dp(16), dp(16));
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
        b.setText(s); b.setAllCaps(false); b.setTextSize(primary ? 17 : 16);
        b.setTextColor(primary ? Color.WHITE : TEXT);
        b.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        b.setStateListAnimator(null);
        b.setBackground(pressable(primary ? FILL : CARD2, 16));
        b.setMinHeight(dp(52)); b.setMinimumHeight(dp(52));
        b.setPadding(dp(16), dp(12), dp(16), dp(12));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(0, 0, 0, dp(12));
        b.setLayoutParams(lp);
        b.setOnClickListener(l);
        return b;
    }

    GradientDrawable shape(int color, int radius) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(color); g.setCornerRadius(dp(radius));
        return g;
    }

    /** Rounded background that lights up when touched. */
    Drawable pressable(int color, int radius) {
        return new RippleDrawable(ColorStateList.valueOf(Color.argb(50, 255, 255, 255)), shape(color, radius), shape(Color.WHITE, radius));
    }

    EditText input(String hint, boolean multiline, boolean secret) {
        EditText e = new EditText(c);
        e.setHint(hint); e.setHintTextColor(MUTED); e.setTextColor(TEXT); e.setTextSize(15);
        GradientDrawable g = shape(CARD, 14);
        g.setStroke(dp(1), Color.parseColor("#34343F"));
        e.setBackground(g);
        e.setTextSize(16);
        e.setMinHeight(dp(50));
        e.setPadding(dp(14), dp(12), dp(14), dp(12));
        if (multiline) { e.setMinLines(5); e.setMaxLines(10); e.setGravity(Gravity.TOP | Gravity.START); }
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

    // ------------------------------------------------------------------ 2.8.0 blocks shared by every page

    /** Small grey title above a group. */
    TextView label(String s) {
        TextView t = text(s, 14, MUTED);
        t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        t.setPadding(dp(4), dp(6), dp(4), dp(8));
        if (Build.VERSION.SDK_INT >= 28) t.setAccessibilityHeading(true);
        return t;
    }

    /** Grey explanation line between blocks. */
    TextView note(String s) {
        TextView t = text(s, 14, MUTED);
        t.setPadding(dp(4), 0, dp(4), dp(12));
        return t;
    }

    /** Card with one coloured line and one sentence: the state of the page. */
    LinearLayout state(String title, int color, String why) {
        LinearLayout l = card();
        TextView t = text(title, 19, color);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        l.addView(t);
        if (why != null && !why.isEmpty()) { TextView w = text(why, 15, Color.parseColor("#D5D5DC")); w.setPadding(0, dp(6), 0, 0); l.addView(w); }
        return l;
    }

    /** Thin progress line; max 0 = unknown length. */
    ProgressBar bar(int done, int max) {
        ProgressBar p = new ProgressBar(c, null, android.R.attr.progressBarStyleHorizontal);
        p.setProgressTintList(ColorStateList.valueOf(ACCENT));
        p.setIndeterminateTintList(ColorStateList.valueOf(ACCENT));
        p.setIndeterminate(max <= 0);
        if (max > 0) { p.setMax(max); p.setProgress(done); }
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, dp(14));
        lp.setMargins(dp(2), 0, dp(2), dp(12));
        p.setLayoutParams(lp);
        return p;
    }

    ImageView icon(int res, int color, int size) {
        ImageView i = new ImageView(c);
        i.setImageResource(res);
        i.setColorFilter(color);
        i.setLayoutParams(new LinearLayout.LayoutParams(dp(size), dp(size)));
        i.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        return i;
    }

    /** Rows in one rounded card, separated by thin lines. */
    LinearLayout group(Row... rows) { return group(java.util.Arrays.asList(rows)); }

    LinearLayout group(java.util.List<Row> rows) {
        LinearLayout g = column();
        g.setBackground(shape(CARD, 18));
        g.setClipToOutline(true);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(0, 0, 0, dp(12));
        g.setLayoutParams(lp);
        for (Row r : rows) {
            if (r == null) continue;
            if (g.getChildCount() > 0) { View line = new View(c); line.setBackgroundColor(LINE); g.addView(line, new LinearLayout.LayoutParams(-1, Math.max(1, dp(1)))); }
            g.addView(r.view());
        }
        return g;
    }

    Row row(String title) { return new Row(title); }

    /** One line of a group: icon, title, short text under it, a value or a switch on the right, an arrow when it opens something. */
    final class Row {
        private final String title;
        private String sub, value, badge, detail, emoji;
        private int icon, iconColor = ICON, subColor = MUTED, valueColor = MUTED, badgeColor;
        private Drawable picture;
        private Boolean on;
        private Boolean selected;
        private Toggle toggle;
        private Runnable tap;

        Row(String title) { this.title = title == null ? "" : title; }
        Row icon(int res) { icon = res; return this; }
        Row icon(int res, int color) { icon = res; iconColor = color; return this; }
        Row emoji(String e) { emoji = e; return this; }
        /** App icon, or a coloured letter until it is known. */
        Row app(Drawable d, boolean warn) {
            picture = d; badge = title.isEmpty() ? "?" : new String(Character.toChars(title.codePointAt(0))).toUpperCase(java.util.Locale.ROOT);
            badgeColor = Color.parseColor(warn ? "#6B4A12" : "#27405F"); return this;
        }
        Row sub(String s) { sub = s; return this; }
        Row sub(String s, int color) { sub = s; subColor = color; return this; }
        Row value(String s) { value = s; return this; }
        Row value(String s, int color) { value = s; valueColor = color; return this; }
        Row open(Runnable r) { tap = r; return this; }
        /** Opens and closes this longer text under the row. */
        Row detail(String s) { detail = s; return this; }
        Row toggle(boolean isOn, Toggle t) { on = isOn; toggle = t; return this; }
        Row choice(boolean chosen, Runnable r) { selected = chosen; tap = r; return this; }

        View view() {
            final LinearLayout box = column();
            LinearLayout r = Ui.this.row();
            r.setMinimumHeight(dp(58));
            r.setPadding(dp(14), dp(9), dp(14), dp(9));
            if (picture != null) {
                ImageView i = new ImageView(c);
                i.setImageDrawable(picture);
                i.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
                r.addView(i, new LinearLayout.LayoutParams(dp(36), dp(36)));
            } else if (badge != null) {
                TextView b = text(badge, 16, TEXT); b.setTypeface(Typeface.DEFAULT_BOLD); b.setGravity(Gravity.CENTER);
                b.setBackground(shape(badgeColor, 11));
                b.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
                r.addView(b, new LinearLayout.LayoutParams(dp(36), dp(36)));
            } else if (icon != 0) r.addView(Ui.this.icon(icon, iconColor, 23));
            else if (emoji != null && !emoji.isEmpty()) { TextView e = text(emoji, 17, iconColor); e.setGravity(Gravity.CENTER); r.addView(e, new LinearLayout.LayoutParams(dp(26), -2)); }
            LinearLayout texts = column();
            texts.setPadding(r.getChildCount() > 0 ? dp(13) : 0, 0, dp(8), 0);
            texts.addView(text(title, 16, TEXT));
            if (sub != null && !sub.isEmpty()) texts.addView(text(sub, 13, subColor));
            r.addView(texts, new LinearLayout.LayoutParams(0, -2, 1f));
            if (value != null && !value.isEmpty()) {
                TextView v = text(value, 14, valueColor);
                v.setGravity(Gravity.END); v.setMaxWidth(dp(150));
                r.addView(v);
            }
            box.addView(r);
            if (on != null) {
                final Switch sw = new Switch(c);
                sw.setChecked(on);
                sw.setThumbTintList(ColorStateList.valueOf(Color.WHITE));
                sw.setTrackTintList(new ColorStateList(new int[][]{{android.R.attr.state_checked}, {}}, new int[]{FILL, Color.parseColor("#8A8A96")}));
                sw.setTrackTintMode(android.graphics.PorterDuff.Mode.SRC_IN);
                sw.setContentDescription(title);
                r.addView(sw);
                sw.setOnCheckedChangeListener((b, now) -> toggle.changed(sw, now));
                r.setOnClickListener(v -> sw.toggle());
            } else if (selected != null) {
                if (selected) r.addView(Ui.this.icon(R.drawable.ic_k_check, GREEN, 22));
                r.setContentDescription(title + (selected ? ", ales" : ""));
                r.setOnClickListener(v -> tap.run());
            } else if (detail != null) {
                final TextView d = text(detail, 14, Color.parseColor("#D5D5DC"));
                d.setTextIsSelectable(true);
                d.setPadding(dp(14), 0, dp(14), dp(14));
                d.setVisibility(View.GONE);
                final ImageView arrow = Ui.this.icon(R.drawable.ic_k_next, MUTED, 16);
                arrow.setRotation(90);
                r.addView(arrow);
                box.addView(d);
                r.setOnClickListener(v -> {
                    boolean open = d.getVisibility() != View.VISIBLE;
                    d.setVisibility(open ? View.VISIBLE : View.GONE);
                    arrow.setRotation(open ? -90 : 90);
                });
            } else if (tap != null) {
                r.addView(Ui.this.icon(R.drawable.ic_k_next, Color.parseColor("#80808C"), 16));
                r.setOnClickListener(v -> tap.run());
            }
            if (r.isClickable()) r.setBackground(new RippleDrawable(ColorStateList.valueOf(Color.argb(40, 255, 255, 255)), null, shape(Color.WHITE, 0)));
            return box;
        }
    }

    interface Toggle { void changed(Switch s, boolean on); }

    /** Square button of the "panel" home screen. */
    View tile(int icon, String title, String sub, int subColor, Runnable tap) {
        LinearLayout t = column();
        t.setBackground(pressable(CARD, 18));
        t.setPadding(dp(14), dp(14), dp(14), dp(14));
        t.setMinimumHeight(dp(112));
        t.addView(this.icon(icon, ICON, 24));
        t.addView(new View(c), new LinearLayout.LayoutParams(1, 0, 1f));
        TextView a = text(title, 15, TEXT); a.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL)); a.setPadding(0, dp(10), 0, 0);
        t.addView(a);
        t.addView(text(sub, 13, subColor));
        t.setOnClickListener(v -> tap.run());
        return t;
    }

    /** The big shield of the home screen: green with a tick, red or grey with "!". */
    View shield(int color, boolean ok, boolean halo, int size) {
        View v = new View(c) {
            private final Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);
            @Override protected void onDraw(Canvas k) {
                float s = getWidth() / (halo ? 108f : 68f);
                k.scale(s, s);
                if (!halo) k.translate(-20, -20);
                p.setStyle(Paint.Style.FILL);
                if (halo) { p.setColor(Color.argb(40, Color.red(color), Color.green(color), Color.blue(color))); k.drawCircle(54, 54, 52, p); }
                p.setColor(color);
                Path q = new Path();
                q.moveTo(54, 24); q.lineTo(78, 33); q.lineTo(78, 51); q.cubicTo(78, 67, 68, 78, 54, 84); q.cubicTo(40, 78, 30, 67, 30, 51); q.lineTo(30, 33); q.close();
                k.drawPath(q, p);
                p.setStyle(Paint.Style.STROKE); p.setStrokeWidth(5); p.setStrokeCap(Paint.Cap.ROUND); p.setStrokeJoin(Paint.Join.ROUND); p.setColor(BG);
                Path m = new Path();
                if (ok) { m.moveTo(43, 53); m.lineTo(51, 61); m.lineTo(66, 45); }
                else { m.moveTo(54, 40); m.lineTo(54, 57); m.moveTo(54, 67); m.lineTo(54, 67.5f); }
                k.drawPath(m, p);
            }
        };
        v.setLayoutParams(new LinearLayout.LayoutParams(dp(size), dp(size)));
        v.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        return v;
    }
}
