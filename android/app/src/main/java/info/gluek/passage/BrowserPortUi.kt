package info.gluek.passage

import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.drawable.RippleDrawable
import android.os.Handler
import android.graphics.Typeface
import android.os.Looper
import android.text.TextUtils
import android.view.View
import android.widget.LinearLayout
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast

/** The switch's rules without views: a revert is not a user change, and a restart in progress hides "not listening". */
internal class BrowserSwitchLogic(
    private val apply: (Boolean) -> Unit,
    private val enabled: () -> Boolean,
    private val setChecked: (Boolean) -> Unit,
    private val onNoPort: () -> Unit,
) {
    private var reverting = false
    var restartPending = false
        private set

    /** The listener of the switch; [on] is the new position. True when the setting changed. */
    fun changed(on: Boolean, serviceActive: Boolean): Boolean {
        if (reverting) return false
        return try {
            apply(on)
            restartPending = on && serviceActive
            true
        } catch (_: IllegalStateException) {
            reverting = true
            try { setChecked(enabled()) } finally { reverting = false }
            onNoPort()
            false
        }
    }

    fun restartDone() { restartPending = false }

    /** Whether any status may be shown now: not after the switch went off. */
    fun mayShowStatus() = enabled()

    /** Whether a status without a listening port may be shown now. */
    fun mayShowNotListening() = enabled() && !restartPending
}

object BrowserPortUi {
    fun controls(context: Context, settings: Settings): LinearLayout =
        LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            val form = LinearLayout(context).apply { orientation = LinearLayout.VERTICAL }
            val statusView = Ui.hint(context, "")
            val handler = Handler(Looper.getMainLooper())
            var detached = false
            lateinit var logic: BrowserSwitchLogic
            fun refreshStatus() {
                if (!settings.browserEnabled || !PassageService.active) {
                    statusView.text = ""
                    return
                }
                Thread {
                    // null: the port is not open
                    val text: String? = try {
                        BrowserPort.status(Native.json(Native.status(500)).optJSONObject("browser"))?.let {
                            context.getString(R.string.status_browser, it.port, it.hosts, it.total,
                                it.lastOk.ifEmpty { context.getString(R.string.status_browser_none) })
                        }
                    } catch (_: Throwable) { "" }
                    handler.post {
                        if (detached) return@post
                        statusView.text = when {
                            !logic.mayShowStatus() -> ""
                            text != null -> text
                            logic.mayShowNotListening() -> context.getString(R.string.browser_not_listening)
                            else -> ""
                        }
                    }
                }.start()
            }
            fun render() {
                form.removeAllViews()
                if (!settings.browserEnabled) return
                val port = try { settings.browserPort } catch (_: IllegalStateException) { return }
                val gap = Ui.dp(context, 14)
                fun copyUrl() = Ui.copy(context, "Passage PAC address", BrowserPort.pacUrl(port), context.getString(R.string.browser_copied))
                form.addView(TextView(context).apply {
                    text = BrowserPort.pacUrl(port)
                    typeface = Typeface.MONOSPACE
                    textSize = 16f
                    maxLines = 1
                    ellipsize = TextUtils.TruncateAt.MIDDLE
                    val radius = Ui.dp(context, 8).toFloat()
                    background = RippleDrawable(
                        ColorStateList.valueOf(Ui.accent(context) and 0x00FFFFFF or 0x33000000),
                        Ui.rounded(radius, context.getColor(R.color.value_background)),
                        Ui.rounded(radius, Color.BLACK))
                    isClickable = true
                    setOnClickListener { copyUrl() }
                    setPadding(Ui.dp(context, 10), Ui.dp(context, 11), Ui.dp(context, 10), Ui.dp(context, 11))
                }, LinearLayout.LayoutParams(-1, -2).apply { topMargin = gap })
                form.addView(Ui.outlinedButton(context, context.getString(R.string.browser_copy)) { copyUrl() },
                    LinearLayout.LayoutParams(-1, -2).apply { topMargin = gap; bottomMargin = gap })
                form.addView(statusView)
                refreshStatus()
            }
            val switch = Switch(context)
            logic = BrowserSwitchLogic(
                apply = { settings.setBrowser(context, it) },
                enabled = { settings.browserEnabled },
                setChecked = { switch.isChecked = it },
                onNoPort = { Toast.makeText(context, R.string.whatsapp_no_ports, Toast.LENGTH_LONG).show() })
            addView(switch.apply {
                text = context.getString(R.string.browser_switch)
                isChecked = settings.browserEnabled
                setOnCheckedChangeListener { _, on ->
                    if (!logic.changed(on, PassageService.active)) return@setOnCheckedChangeListener
                    handler.removeCallbacksAndMessages(null)
                    statusView.text = ""
                    if (logic.restartPending) handler.postDelayed({ logic.restartDone(); refreshStatus() }, 2500)
                    render()
                }
            })
            addOnAttachStateChangeListener(object : View.OnAttachStateChangeListener {
                override fun onViewAttachedToWindow(v: View) { detached = false }
                override fun onViewDetachedFromWindow(v: View) {
                    detached = true
                    handler.removeCallbacksAndMessages(null)
                }
            })
            addView(Ui.hint(context, context.getString(R.string.browser_help)).apply { setPadding(0, Ui.dp(context, 8), 0, 0) })
            addView(form)
            render()
        }
}
