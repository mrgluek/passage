package info.gluek.passage

import org.json.JSONObject

/**
 * What the app reads from routes_config, parsed once per stored value. The
 * screens ask for it every 2 s; parsing the text each time made a lot of garbage.
 * A new stored string replaces the entry, so a saved change is seen at once.
 */
object RoutesCache {
    class Parsed internal constructor(
        private val subscriptionRows: List<JSONObject>,
        private val installedRoutes: List<Settings.Route>,
        /** The config is empty: a stored link alone stands for the legacy route. */
        private val legacyForLink: Boolean,
        private val saved: List<Settings.SavedRoute>,
    ) {
        fun installed(hasLink: Boolean): List<Settings.Route> =
            if (legacyForLink && hasLink) LEGACY else installedRoutes

        /** Fresh copies, so a caller cannot change the cached rows. */
        val subscriptions: List<JSONObject> get() = subscriptionRows.map { JSONObject(it.toString()) }
        val subscriptionCount: Int get() = subscriptionRows.size
        val hasSubscriptions: Boolean get() = subscriptionRows.isNotEmpty()

        /** Fresh copies: callers edit them. */
        fun savedRoutes(): List<Settings.SavedRoute> = saved.map { it.copy() }
        val hasSavedRoutes: Boolean get() = saved.isNotEmpty()
    }

    private val LEGACY = listOf(Settings.Route("legacy-dns", "soar", 100))
    private var raw: String? = null
    private var entry: Parsed? = null

    /** Number of full parses since process start. */
    @Volatile var parses = 0
        private set

    @Synchronized
    fun of(text: String): Parsed {
        val cached = entry
        if (cached != null && (raw === text || raw == text)) return cached
        val parsed = parse(text)
        raw = text
        entry = parsed
        return parsed
    }

    @Synchronized
    fun clear() {
        raw = null
        entry = null
    }

    private fun parse(config: String): Parsed {
        parses++
        val (installed, legacyForLink) = installed(config)
        return Parsed(subscriptions(config), installed, legacyForLink, saved(config))
    }

    private fun subscriptions(config: String): List<JSONObject> =
        try { Subscriptions.rows(JSONObject(config)) } catch (_: Exception) { emptyList() }

    private fun installed(config: String): Pair<List<Settings.Route>, Boolean> {
        if (config.isEmpty()) return emptyList<Settings.Route>() to true
        return try {
            val json = JSONObject(config)
            val routes = json.optJSONArray("routes")
                ?: return (if (json.optString("zone").isNotEmpty()) LEGACY else emptyList()) to false
            val edits = json.optJSONObject("route_edits")
            (0 until routes.length()).map { routes.getJSONObject(it) }
                .filter { r ->
                    val edit = edits?.optJSONObject(r.getString("id"))
                    !(edit != null && edit.optBoolean("off"))
                }
                .map { r ->
                    val id = r.getString("id")
                    val edit = edits?.optJSONObject(id)
                    val p = if (edit != null && edit.has("priority")) edit.optInt("priority") else r.optInt("priority")
                    Settings.Route(id, r.getString("type"), p, Subscriptions.owner(json, id))
                }
                .filter { it.type in Settings.ROUTE_KINDS && it.type != "my" }
                .sortedWith(compareBy({ it.priority }, { it.id })) to false
        } catch (_: Exception) {
            emptyList<Settings.Route>() to false
        }
    }

    private fun saved(config: String): List<Settings.SavedRoute> {
        if (config.isEmpty()) return emptyList()
        return try {
            val json = JSONObject(config)
            val routes = json.optJSONArray("routes") ?: return emptyList()
            val edits = json.optJSONObject("route_edits")
            (0 until routes.length()).map { routes.getJSONObject(it) }
                .map { r ->
                    val id = r.getString("id")
                    val type = r.getString("type")
                    val origPriority = r.optInt("priority")
                    val edit = edits?.optJSONObject(id)
                    val p = if (edit != null && edit.has("priority")) edit.optInt("priority") else origPriority
                    val on = !(edit != null && edit.optBoolean("off"))
                    Settings.SavedRoute(id, type, origPriority, p, on, Subscriptions.owner(json, id))
                }
                .sortedWith(compareBy<Settings.SavedRoute> { !it.on }.thenBy { it.priority }.thenBy { it.id })
        } catch (_: Exception) {
            emptyList()
        }
    }
}
