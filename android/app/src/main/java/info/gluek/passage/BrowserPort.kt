package info.gluek.passage

import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone

/** The loopback port for browsers with a PAC (Firefox, IronFox): only names in the site list. Apps use the main port. */
object BrowserPort {
    fun configure(config: JSONObject, enabled: Boolean, port: Int): JSONObject = config.apply {
        remove("browser_listen")
        if (enabled && port != 0) put("browser_listen", "${Settings.HOST}:$port")
    }

    fun pacUrl(port: Int) = "http://${Settings.HOST}:$port/proxy.pac"

    /** port is 0 while the browser port is closed: the main port still counts site-list connections. */
    data class Status(val port: Int, val hosts: Int, val total: Long, val lastOk: String)

    /** Counters from the status JSON's "browser" part; null while the browser port is off. */
    fun status(browser: JSONObject?, zone: TimeZone = TimeZone.getDefault()): Status? =
        sites(browser, zone)?.takeIf { it.port != 0 }

    /** The same counters without the port requirement; null when there is no site list. */
    fun sites(browser: JSONObject?, zone: TimeZone = TimeZone.getDefault()): Status? {
        browser ?: return null
        val port = browser.optString("addr").substringAfterLast(':').toIntOrNull() ?: 0
        val stamp = try {
            SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ssXXX", Locale.ROOT)
                .parse(browser.optString("last_ok").replace(Regex("\\.\\d+"), ""))?.takeIf { it.time > 0 }
        } catch (_: Exception) { null }
        val last = stamp?.let { SimpleDateFormat("HH:mm", Locale.ROOT).apply { timeZone = zone }.format(it) } ?: ""
        return Status(port, browser.optInt("hosts"), browser.optLong("total"), last)
    }
}
