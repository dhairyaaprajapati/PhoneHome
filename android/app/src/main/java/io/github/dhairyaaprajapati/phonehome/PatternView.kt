package io.github.dhairyaaprajapati.phonehome

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.PointF
import android.util.AttributeSet
import android.view.HapticFeedbackConstants
import android.view.MotionEvent
import android.view.View
import kotlin.math.hypot

/** A 3x3 dot pad for the owner pattern. Dots are numbered 0-8, left to right, top to bottom. */
class PatternView @JvmOverloads constructor(context: Context, attrs: AttributeSet? = null) : View(context, attrs) {

    var onComplete: ((List<Int>) -> Unit)? = null

    private val selected = ArrayList<Int>()
    private var fingerX = -1f
    private var fingerY = -1f
    private var error = false
    private val density = resources.displayMetrics.density

    private val dotPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = context.getColor(R.color.ink2) }
    private val activePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = context.getColor(R.color.steel) }
    private val errorPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = context.getColor(R.color.orange) }
    private val linePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = 6 * density
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }

    init {
        contentDescription = context.getString(R.string.pattern_pad)
        isHapticFeedbackEnabled = true
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val available = View.MeasureSpec.getSize(widthMeasureSpec)
        val size = minOf(if (available > 0) available else Int.MAX_VALUE, (300 * density).toInt())
        setMeasuredDimension(size, size)
    }

    private fun center(index: Int): PointF {
        val cellW = width / 3f
        val cellH = height / 3f
        return PointF(cellW * (index % 3) + cellW / 2, cellH * (index / 3) + cellH / 2)
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val accent = if (error) errorPaint else activePaint
        linePaint.color = accent.color
        for (k in 1 until selected.size) {
            val a = center(selected[k - 1])
            val b = center(selected[k])
            canvas.drawLine(a.x, a.y, b.x, b.y, linePaint)
        }
        if (selected.isNotEmpty() && fingerX >= 0 && !error) {
            val a = center(selected.last())
            canvas.drawLine(a.x, a.y, fingerX, fingerY, linePaint)
        }
        for (i in 0 until 9) {
            val c = center(i)
            val on = i in selected
            canvas.drawCircle(c.x, c.y, (if (on) 13 else 7) * density, if (on) accent else dotPaint)
        }
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        if (!isEnabled) return false
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                clear()
                parent?.requestDisallowInterceptTouchEvent(true)
                hit(event.x, event.y)
            }
            MotionEvent.ACTION_MOVE -> hit(event.x, event.y)
            MotionEvent.ACTION_UP -> {
                fingerX = -1f
                invalidate()
                performClick()
                if (selected.isNotEmpty()) onComplete?.invoke(ArrayList(selected))
            }
            MotionEvent.ACTION_CANCEL -> clear()
        }
        return true
    }

    override fun performClick(): Boolean {
        super.performClick()
        return true
    }

    private fun hit(x: Float, y: Float) {
        fingerX = x
        fingerY = y
        val radius = width / 3f * 0.34f
        for (i in 0 until 9) {
            if (i in selected) continue
            val c = center(i)
            if (hypot(x - c.x, y - c.y) <= radius) {
                // Passing straight over a dot (0 -> 2 crosses 1) selects it too, as Android's pattern lock does.
                val last = selected.lastOrNull()
                if (last != null) {
                    val middle = between(last, i)
                    if (middle != null && middle !in selected) selected.add(middle)
                }
                selected.add(i)
                performHapticFeedback(HapticFeedbackConstants.VIRTUAL_KEY)
            }
        }
        invalidate()
    }

    private fun between(a: Int, b: Int): Int? {
        val rows = a / 3 + b / 3
        val cols = a % 3 + b % 3
        if (rows % 2 != 0 || cols % 2 != 0) return null
        return (rows / 2) * 3 + cols / 2
    }

    fun clear() {
        selected.clear()
        error = false
        fingerX = -1f
        invalidate()
    }

    /** Flash the pattern in orange, then clear it. */
    fun showError() {
        error = true
        invalidate()
        postDelayed({ clear() }, 900)
    }
}
