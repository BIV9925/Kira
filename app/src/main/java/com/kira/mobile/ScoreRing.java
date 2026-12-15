package com.kira.mobile;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.view.View;
import android.view.animation.DecelerateInterpolator;

import java.util.HashMap;
import java.util.Map;

/** Score gauge: a 270° arc that fills up to the score, colored from red (0) through amber to green (100). */
final class ScoreRing extends View {
    private static final Map<String, Integer> SHOWN = new HashMap<String, Integer>();   // animate only when a score changes

    private final Paint track = new Paint(Paint.ANTI_ALIAS_FLAG), arc = new Paint(Paint.ANTI_ALIAS_FLAG),
        glow = new Paint(Paint.ANTI_ALIAS_FLAG), big = new Paint(Paint.ANTI_ALIAS_FLAG), small = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF box = new RectF();
    private final float density;
    private float shown;          // value currently drawn (animated)
    private int target;
    private boolean pending;      // "se calculează…"

    ScoreRing(Context c, String key, int score, boolean pending) {
        super(c);
        density = c.getResources().getDisplayMetrics().density;
        this.pending = pending;
        target = Math.max(0, Math.min(100, score));
        track.setStyle(Paint.Style.STROKE); track.setStrokeCap(Paint.Cap.ROUND); track.setColor(0xFF2A2A33);
        arc.setStyle(Paint.Style.STROKE); arc.setStrokeCap(Paint.Cap.ROUND);
        glow.setStyle(Paint.Style.STROKE); glow.setStrokeCap(Paint.Cap.ROUND);
        big.setColor(Ui.TEXT); big.setTextAlign(Paint.Align.CENTER); big.setTypeface(Typeface.DEFAULT_BOLD);
        small.setColor(Ui.MUTED); small.setTextAlign(Paint.Align.CENTER);
        Integer before = SHOWN.get(key);
        if (pending) { shown = 0; return; }
        SHOWN.put(key, target);
        if (before != null && before == target) { shown = target; return; }
        ValueAnimator a = ValueAnimator.ofFloat(before == null ? 0 : before, target);
        a.setDuration(900);
        a.setInterpolator(new DecelerateInterpolator(1.6f));
        a.addUpdateListener(new ValueAnimator.AnimatorUpdateListener() {
            @Override public void onAnimationUpdate(ValueAnimator va) { shown = (Float) va.getAnimatedValue(); invalidate(); }
        });
        a.start();
    }

    static int colorFor(float score) {
        int red = 0xFFE0313B, amber = 0xFFF2A93B, green = 0xFF3DDC84;
        return score < 50 ? mix(red, amber, score / 50f) : mix(amber, green, (score - 50) / 50f);
    }

    private static int mix(int a, int b, float t) {
        t = Math.max(0, Math.min(1, t));
        return Color.argb(255,
            (int) (Color.red(a) + (Color.red(b) - Color.red(a)) * t),
            (int) (Color.green(a) + (Color.green(b) - Color.green(a)) * t),
            (int) (Color.blue(a) + (Color.blue(b) - Color.blue(a)) * t));
    }

    @Override protected void onMeasure(int w, int h) {
        int size = MeasureSpec.getSize(w);
        int max = (int) (132 * density);
        int s = Math.min(size > 0 ? size : max, max);
        setMeasuredDimension(MeasureSpec.getMode(w) == MeasureSpec.EXACTLY ? size : s, s);
    }

    @Override protected void onDraw(Canvas canvas) {
        float stroke = 10 * density;
        float s = Math.min(getWidth(), getHeight());
        float left = (getWidth() - s) / 2f + stroke, top = stroke;
        box.set(left, top, left + s - 2 * stroke, top + s - 2 * stroke);
        track.setStrokeWidth(stroke);
        canvas.drawArc(box, 135, 270, false, track);
        int col = colorFor(shown);
        if (!pending && shown > 0.5f) {
            glow.setStrokeWidth(stroke * 1.9f); glow.setColor(col); glow.setAlpha(45);
            canvas.drawArc(box, 135, 270 * shown / 100f, false, glow);
            arc.setStrokeWidth(stroke); arc.setColor(col);
            canvas.drawArc(box, 135, 270 * shown / 100f, false, arc);
        }
        float cx = getWidth() / 2f, cy = box.centerY();
        big.setTextSize(s * 0.24f);
        small.setTextSize(s * 0.11f);
        if (pending) {
            big.setColor(Ui.MUTED);
            canvas.drawText("…", cx, cy + big.getTextSize() * 0.35f, big);
            return;
        }
        big.setColor(col);
        String num = String.valueOf(Math.round(shown));
        float w = big.measureText(num);
        canvas.drawText(num, cx - small.measureText("%") * 0.3f, cy + big.getTextSize() * 0.35f, big);
        canvas.drawText("%", cx + w / 2f + small.measureText("%") * 0.25f, cy + big.getTextSize() * 0.35f, small);
        canvas.drawText("din 100", cx, cy + big.getTextSize() * 0.35f + small.getTextSize() * 1.6f, small);
    }
}
