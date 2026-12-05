package info.gluek.passage

import android.content.Context
import android.os.Handler
import android.os.Looper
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
                form.addView(Ui.valueBlock(context, listOf(context.getString(R.string.browser_address) to "${Settings.HOST}:$port")))
                form.addView(Ui.outlinedButton(context, context.getString(R.string.browser_copy)) {
                    Ui.copy(context, "Passage browser port", "socks5://${Settings.HOST}:$port", context.getString(R.string.browser_copied))
                })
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
            addView(Ui.hint(context, context.getString(R.string.browser_help)))
            addView(form)
            render()
        }
}
