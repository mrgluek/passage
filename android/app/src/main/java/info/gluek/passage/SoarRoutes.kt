package info.gluek.passage

import org.json.JSONObject

/** The soar routes in a router status, for the wake lock and its log line. */
internal object SoarRoutes {
    private fun routes(status: JSONObject?): List<JSONObject> {
        val tunnels = status?.optJSONArray("tunnels") ?: return emptyList()
        return (0 until tunnels.length()).map { tunnels.getJSONObject(it) }.filter { it.optString("type") == "soar" }
    }

    fun inUse(status: JSONObject?): Boolean = routes(status).any { it.optString("state") == "up" }

    /** The routes that are up or still have open streams, each as ", id streams=n". */
    fun describe(status: JSONObject?): String = routes(status)
        .filter { it.optString("state") == "up" || it.optInt("streams") > 0 }
        .joinToString("") { route ->
            val state = route.optString("state")
            val note = if (state == "up") "" else " $state"
            ", ${route.optString("id")}$note streams=${route.optInt("streams")}"
        }
}
