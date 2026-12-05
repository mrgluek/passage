package info.gluek.passage

import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone

/** The loopback port for apps that cannot send a SOCKS5 password: only names in the site list. */
object BrowserPort {
    fun configure(config: JSONObject, enabled: Boolean, port: Int): JSONObject = config.apply {
        remove("browser_listen")
        if (enabled && port != 0) put("browser_listen", "${Settings.HOST}:$port")
    }

    data class Status(val port: Int, val hosts: Int, val total: Long, val lastOk: String)

    /** Counters from the status JSON's "browser" part; null while the listener is off. */
    fun status(browser: JSONObject?, zone: TimeZone = TimeZone.getDefault()): Status? {
        browser ?: return null
        val port = browser.optString("addr").substringAfterLast(':').toIntOrNull() ?: return null
        val stamp = try {
            SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ssXXX", Locale.ROOT)
                .parse(browser.optString("last_ok").replace(Regex("\\.\\d+"), ""))?.takeIf { it.time > 0 }
        } catch (_: Exception) { null }
        val last = stamp?.let { SimpleDateFormat("HH:mm", Locale.ROOT).apply { timeZone = zone }.format(it) } ?: ""
        return Status(port, browser.optInt("hosts"), browser.optLong("total"), last)
    }
}
