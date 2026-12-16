package info.gluek.passage

import org.json.JSONArray
import org.json.JSONObject

/**
 * Keeps a damaged routes_config from crashing the app or being lost: the raw
 * text stays under a backup key, and readers see an empty config instead.
 * The content is never logged: it holds keys and tickets.
 */
object RoutesGuard {
    const val KEY = "routes_config"
    const val NOTICE_KEY = "routes_corrupt_notice"
    private const val PREFIX = "routes_config.corrupt-"
    const val MAX_BACKUPS = 3

    interface Store {
        fun all(): Map<String, String>
        /** One value without copying the whole store. */
        fun get(key: String): String? = all()[key]
        fun put(key: String, value: String)
        fun remove(key: String)
    }

    /** True if [raw] is empty or a config object of the shape the app reads. */
    fun valid(raw: String): Boolean {
        if (raw.isEmpty()) return true
        return try {
            val json = JSONObject(raw)
            val routes = json.opt("routes")
            if (json.has("routes") && routes !is JSONArray) return false
            if (routes is JSONArray) for (i in 0 until routes.length()) {
                val r = routes.optJSONObject(i) ?: return false
                if (r.opt("id") !is String || r.opt("type") !is String) return false
            }
            val subs = json.opt("subscriptions")
            if (json.has("subscriptions") && subs !is JSONArray) return false
            if (subs is JSONArray) for (i in 0 until subs.length()) if (subs.optJSONObject(i) == null) return false
            val edits = json.opt("route_edits")
            if (json.has("route_edits") && edits !is JSONObject) return false
            true
        } catch (_: Exception) {
            false
        }
    }

    private var checked: String? = null
    private var checkedValid = false

    /** [valid] for the same text is computed once. */
    @Synchronized
    private fun validCached(raw: String): Boolean {
        if (checked === raw || checked == raw) return checkedValid
        val ok = valid(raw)
        checked = raw
        checkedValid = ok
        return ok
    }

    /**
     * The stored config, or "" if it is damaged. A damaged value is copied to a
     * backup key once (the same text is not copied again) and left in place
     * until a save replaces it.
     */
    fun read(store: Store, now: Long): String {
        val raw = store.get(KEY) ?: ""
        if (validCached(raw)) return raw
        val backups = store.all().filterKeys { it.startsWith(PREFIX) }
        if (backups.values.none { it == raw }) {
            var key = PREFIX + stamp(now)
            var n = 1
            while (key in backups) key = PREFIX + stamp(now) + "-" + n++
            store.put(key, raw)
            store.put(NOTICE_KEY, "1")
            val keys = (backups.keys + key).sorted()
            keys.dropLast(MAX_BACKUPS).forEach { store.remove(it) }
        }
        return ""
    }

    private fun stamp(now: Long): String {
        val f = java.text.SimpleDateFormat("yyyyMMdd'T'HHmmss'Z'", java.util.Locale.ROOT)
        f.timeZone = java.util.TimeZone.getTimeZone("UTC")
        return f.format(java.util.Date(now))
    }
}
