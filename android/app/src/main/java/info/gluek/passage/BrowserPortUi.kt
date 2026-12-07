package info.gluek.passage

import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.drawable.RippleDrawable
import android.os.Handler
import android.graphics.Typeface
import android.os.Looper
import android.text.TextUtils
import android.widget.LinearLayout
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast

object BrowserPortUi {
    fun controls(context: Context, settings: Settings): LinearLayout =
        LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            val form = LinearLayout(context).apply { orientation = LinearLayout.VERTICAL }
            val statusView = Ui.hint(context, "")
            val handler = Handler(Looper.getMainLooper())
            fun refreshStatus() {
                if (!settings.browserEnabled || !PassageService.active) {
                    statusView.text = ""
                    return
                }
                Thread {
                    val text = try {
                        BrowserPort.status(Native.json(Native.status(500)).optJSONObject("browser"))?.let {
                            context.getString(R.string.status_browser, it.port, it.hosts, it.total,
                                it.lastOk.ifEmpty { context.getString(R.string.status_browser_none) })
                        } ?: context.getString(R.string.browser_not_listening)
                    } catch (_: Throwable) { "" }
                    handler.post { statusView.text = text }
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
            addView(Switch(context).apply {
                text = context.getString(R.string.browser_switch)
                isChecked = settings.browserEnabled
                setOnCheckedChangeListener { _, on ->
                    try {
                        settings.setBrowser(context, on)
                        render()
                        if (on) handler.postDelayed(::refreshStatus, 2500)
                    } catch (_: IllegalStateException) {
                        isChecked = settings.browserEnabled
                        Toast.makeText(context, R.string.whatsapp_no_ports, Toast.LENGTH_LONG).show()
                    }
                }
            })
            addView(Ui.hint(context, context.getString(R.string.browser_help)).apply { setPadding(0, Ui.dp(context, 8), 0, 0) })
            addView(form)
            render()
        }
}
