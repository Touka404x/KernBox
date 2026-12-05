package com.sandbox.controller;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RectF;
import android.view.View;

/**
 * Lightweight pure-Canvas geometric toolbar icon view (1.6dp rounded strokes)
 * matching the quiet-luxury Swiss Monograph aesthetic with zero XML or third-party deps.
 */
public final class ToolbarIconView extends View {

    public enum Kind {
        DIAGNOSTICS,
        REFRESH
    }

    private static final float DEFAULT_STROKE_DP = 1.6f;
    private static final float COS_45 = 0.70710678f;

    private final Kind kind;
    private final Paint strokePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF arcBounds = new RectF();
    private final Path arrowPath = new Path();

    public ToolbarIconView(Context context, Kind kind, int color) {
        this(context, kind, color, DEFAULT_STROKE_DP);
    }

    public ToolbarIconView(Context context, Kind kind, int color, float strokeDp) {
        super(context);
        this.kind = kind;
        float density = context.getResources().getDisplayMetrics().density;
        strokePaint.setColor(color);
        strokePaint.setStyle(Paint.Style.STROKE);
        strokePaint.setStrokeCap(Paint.Cap.ROUND);
        strokePaint.setStrokeJoin(Paint.Join.ROUND);
        strokePaint.setStrokeWidth(strokeDp * density);
    }

    public void setIconColor(int color) {
        if (strokePaint.getColor() != color) {
            strokePaint.setColor(color);
            invalidate();
        }
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        int availW = getWidth() - getPaddingLeft() - getPaddingRight();
        int availH = getHeight() - getPaddingTop() - getPaddingBottom();
        if (availW <= 0 || availH <= 0) {
            return;
        }
        float cx = getPaddingLeft() + availW * 0.5f;
        float cy = getPaddingTop() + availH * 0.5f;
        float size = Math.min(availW, availH);

        if (kind == Kind.DIAGNOSTICS) {
            drawDiagnostics(canvas, cx, cy, size);
        } else {
            drawRefresh(canvas, cx, cy, size);
        }
    }

    private void drawDiagnostics(Canvas canvas, float cx, float cy, float size) {
        float halfSpan = size * 0.38f;
        float x0 = cx - halfSpan;
        float x1 = cx + halfSpan;
        float span = x1 - x0;
        float yStep = size * 0.30f;
        float knobR = size * 0.10f;

        drawSliderRow(canvas, x0, x1, cy - yStep, x0 + span * 0.68f, knobR);
        drawSliderRow(canvas, x0, x1, cy, x0 + span * 0.32f, knobR);
        drawSliderRow(canvas, x0, x1, cy + yStep, x0 + span * 0.60f, knobR);
    }

    private void drawSliderRow(Canvas canvas, float x0, float x1, float y, float kx, float knobR) {
        float leftEnd = kx - knobR;
        if (leftEnd > x0) {
            canvas.drawLine(x0, y, leftEnd, y, strokePaint);
        }
        float rightStart = kx + knobR;
        if (x1 > rightStart) {
            canvas.drawLine(rightStart, y, x1, y, strokePaint);
        }
        canvas.drawCircle(kx, y, knobR, strokePaint);
    }

    private void drawRefresh(Canvas canvas, float cx, float cy, float size) {
        float r = size * 0.35f;
        arcBounds.set(cx - r, cy - r, cx + r, cy + r);
        canvas.drawArc(arcBounds, 45f, 270f, false, strokePaint);

        float tipX = cx + r * COS_45;
        float tipY = cy - r * COS_45;
        float barb = size * 0.18f;
        arrowPath.rewind();
        arrowPath.moveTo(tipX, tipY - barb);
        arrowPath.lineTo(tipX, tipY);
        arrowPath.lineTo(tipX - barb, tipY);
        canvas.drawPath(arrowPath, strokePaint);
    }
}
