package info.gluek.passage

import android.content.Context
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ClickableSpan
import android.text.style.URLSpan
import android.view.View
import java.io.File
import org.json.JSONArray
import org.json.JSONObject

/**
 * The About block and version lines. The words come from the Go core, the
 * same package the desktop app uses, so every platform says the same thing.
 */
object AboutInfo {
    private fun helperPath(c: Context) = File(c.applicationInfo.nativeLibraryDir, "libpassage_iroh.so").path

    /** The core's answer, or null where the native library is not loaded (JVM tests). */
    fun load(c: Context, version: String, build: Long, lang: String = c.resources.configuration.locales[0].language): JSONObject? = try {
        val request = JSONObject().put("lang", lang).put("app", version).put("build", build).put("helper", helperPath(c))
        Native.json(Native.about(request.toString().toByteArray(Charsets.UTF_8)))
    } catch (_: Throwable) {
        null
    }

    /** The version lines for the status details, one per line; empty without the core. */
    fun statusLines(c: Context, version: String): String =
        load(c, version, 0)?.optJSONArray("status")?.let { lines -> (0 until lines.length()).joinToString("\n") { lines.getString(it) } }.orEmpty()

    /** The report header's soar and helper versions, and the warning for a helper that is not this build's. */
    fun addToReport(c: Context, app: JSONObject, version: String) {
        val info = load(c, version, 0, "en") ?: return
        app.put("soar", info.optString("soar"))
        app.put("helper", info.optString("helper"))
        app.put("helper_warning", info.optString("warning"))
    }

    /** One text view's worth of a row: link parts open their address, an action part runs [onAction]. */
    fun rowText(row: JSONObject, onAction: (action: String, label: String) -> Unit): CharSequence {
        val parts = row.optJSONArray("parts") ?: JSONArray()
        val sb = SpannableStringBuilder()
        for (i in 0 until parts.length()) {
            val part = parts.getJSONObject(i)
            val start = sb.length
            sb.append(part.optString("text"))
            val url = part.optString("url")
            val action = part.optString("action")
            when {
                url.isNotEmpty() -> sb.setSpan(URLSpan(url), start, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                action.isNotEmpty() -> sb.setSpan(object : ClickableSpan() {
                    override fun onClick(widget: View) = onAction(action, part.optString("text"))
                }, start, sb.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            }
        }
        return sb
    }

    fun plain(rows: JSONArray): List<String> = (0 until rows.length()).map { i ->
        val parts = rows.getJSONObject(i).optJSONArray("parts") ?: JSONArray()
        (0 until parts.length()).joinToString("") { parts.getJSONObject(it).optString("text") }
    }
}
