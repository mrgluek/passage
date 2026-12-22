package info.gluek.passage

import android.content.Context
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Subscription display uses only public metadata. */
object Subscriptions {
    fun displayName(name: String): String = buildString {
        var offset = 0
        var count = 0
        while (offset < name.length && count < 64) {
            val codePoint = name.codePointAt(offset)
            offset += Character.charCount(codePoint)
            when (Character.getType(codePoint)) {
                Character.CONTROL.toInt(), Character.FORMAT.toInt(),
                Character.LINE_SEPARATOR.toInt(), Character.PARAGRAPH_SEPARATOR.toInt() -> continue
            }
            appendCodePoint(codePoint)
            count++
        }
    }.trim()

    fun inviteSignerResources(signature: String): List<Int> =
        if (signature == "trusted_author") listOf(R.string.sub_trusted, R.string.sub_takeover)
        else listOf(R.string.sub_unknown)

    fun rows(config: JSONObject): List<JSONObject> {
        val rows = config.optJSONArray("subscriptions") ?: return emptyList()
        return (0 until rows.length()).map { rows.getJSONObject(it) }
    }

    fun owner(config: JSONObject, id: String): String = rows(config).firstOrNull { sub ->
        val ids = sub.optJSONArray("route_ids")
        ids != null && (0 until ids.length()).any { ids.optString(it) == id }
    }?.optString("name")?.let(::displayName).orEmpty()

    fun routeIds(config: JSONObject): Set<String> {
        val routes = config.optJSONArray("routes") ?: return emptySet()
        return (0 until routes.length()).map { routes.getJSONObject(it).getString("id") }.toSet()
    }

    fun delta(before: JSONObject, after: JSONObject): Pair<Int, Int> {
        val old = routeIds(before)
        val new = routeIds(after)
        return (new - old).size to (old - new).size
    }

    data class Notice(val added: Int, val removed: Int, val time: Long? = null) {
        /** A notice without a time can't age out, so it counts as stale. */
        fun stale(now: Long): Boolean = time == null || now - time > 24L * 60 * 60 * 1000
        fun encode(): String = "$added,$removed" + (time?.let { ",$it" } ?: "")
        fun clock(): String? = time?.let {
            java.text.SimpleDateFormat("HH:mm", java.util.Locale.ROOT).format(java.util.Date(it))
        }
    }

    fun decodeNotice(value: String): Notice? {
        val parts = value.split(',')
        if (parts.size !in 2..3) return null
        val added = parts[0].toIntOrNull()?.takeIf { it >= 0 } ?: return null
        val removed = parts[1].toIntOrNull()?.takeIf { it >= 0 } ?: return null
        val time = if (parts.size == 3) parts[2].toLongOrNull()?.takeIf { it > 0 } ?: return null else null
        return Notice(added, removed, time)
    }

    fun refreshNotice(before: JSONObject, after: JSONObject, now: Long): Notice? {
        val (added, removed) = delta(before, after)
        return if (added == 0 && removed == 0) null else Notice(added, removed, now)
    }

    fun errorResource(code: String): Int? = when (code) {
        "", "unchanged" -> null
        "http" -> R.string.sub_error_http
        "size" -> R.string.sub_error_size
        "decrypt" -> R.string.sub_error_decrypt
        "signature" -> R.string.sub_error_signature
        "rollback" -> R.string.sub_error_rollback
        "collision" -> R.string.sub_error_collision
        "required" -> R.string.sub_error_required
        else -> R.string.sub_error_network
    }

    /** The list was updated within a day, so a failed attempt to reach the sources is not shown as a problem. */
    fun freshNetworkFailure(code: String, last: Long, now: Long): Boolean =
        last > 0 && errorResource(code) == R.string.sub_error_network && now - last < 24 * 3600

    fun isClosed(sub: JSONObject): Boolean = sub.optBoolean("closed")

    /** Only whether an invite was kept; the router checks it when sharing. */
    fun canShare(sub: JSONObject): Boolean = !isClosed(sub) && sub.optString("invite").isNotEmpty()

    /** The invite and QR rows from the router; the invite is never logged. */
    class Share(val invite: String, val qr: List<String>)

    /** Null when the subscription has no kept invite or the router refused. */
    fun parseShare(result: JSONObject): Share? {
        if (result.has("error")) return null
        val invite = result.optString("invite").takeIf { it.isNotEmpty() } ?: return null
        val rows = result.optJSONArray("qr")
        val qr = if (rows == null) emptyList() else (0 until rows.length()).map { rows.getString(it) }
        return Share(invite, qr)
    }

    /** Black modules on white with a four-module quiet zone, as ARGB pixels. */
    fun qrPixels(rows: List<String>, scale: Int): Pair<Int, IntArray> {
        val quiet = 4
        val modules = rows.size + 2 * quiet
        val size = modules * scale
        val pixels = IntArray(size * size) { -1 }
        for ((y, row) in rows.withIndex()) for ((x, c) in row.withIndex()) if (c == '1') {
            for (dy in 0 until scale) for (dx in 0 until scale) {
                pixels[((y + quiet) * scale + dy) * size + (x + quiet) * scale + dx] = 0xFF000000.toInt()
            }
        }
        return size to pixels
    }

    /**
     * Routes of this subscription's file that another subscription provides: the router's
     * count when it gave one, else counted from the saved rows (the router is stopped).
     */
    fun sharedRoutes(sub: JSONObject, all: List<JSONObject>): Int {
        if (sub.has("shared")) return sub.optInt("shared")
        val collided = sub.optJSONArray("collided_routes") ?: return 0
        val others = all.filter { it.optString("id") != sub.optString("id") }
        return (0 until collided.length()).count { i ->
            val id = collided.optJSONObject(i)?.optString("id").orEmpty()
            others.any { o ->
                val ids = o.optJSONArray("route_ids")
                ids != null && (0 until ids.length()).any { ids.optString(it) == id }
            }
        }
    }

    /** [row] with the newest check results known, see [Stale.merge]. */
    fun withCheck(row: JSONObject, check: Stale.Check?): JSONObject = if (check == null) row else
        JSONObject(row.toString()).put("last_ok", check.lastOk).put("last_try", check.lastTry)
            .put("last_error", check.lastError).put("issued_at", check.issuedAt)

    fun detail(context: Context, sub: JSONObject, now: Long = System.currentTimeMillis() / 1000, all: List<JSONObject> = emptyList()): String {
        if (isClosed(sub)) return context.getString(R.string.sub_closed)
        val count = if (sub.has("routes")) sub.optInt("routes") else sub.optJSONArray("route_ids")?.length() ?: 0
        val heading = context.resources.getQuantityString(R.plurals.sub_detail, count, sub.optLong("revision"), count)
        val code = sub.optString("last_error")
        val error = errorResource(code)
        val last = sub.optLong("last_ok")
        val fresh = freshNetworkFailure(code, last, now)
        val shared = sharedRoutes(sub, all)
        val lines = mutableListOf(heading)
        if (shared > 0) lines += context.resources.getQuantityString(R.plurals.sub_shared, shared, shared)
        else if (error != null && !fresh) lines += context.getString(error)
        // The last successful check and the installed file's date always show.
        val minutes = ((now - last).coerceAtLeast(0) / 60)
        val time = when {
            last <= 0 -> context.getString(R.string.sub_never)
            minutes < 1 -> context.getString(R.string.sub_just_now)
            minutes < 60 -> context.getString(R.string.sub_minutes, minutes)
            minutes < 1440 -> context.getString(R.string.sub_hours, minutes / 60)
            else -> context.resources.getQuantityString(R.plurals.sub_days, (minutes / 1440).coerceAtMost(Int.MAX_VALUE.toLong()).toInt(), minutes / 1440)
        }
        lines += if (fresh) "$time, ${context.getString(R.string.sub_check_failed)}" else time
        val issued = sub.optLong("issued_at")
        if (issued > 0) lines += context.getString(R.string.sub_issued,
            SimpleDateFormat(context.getString(R.string.date_pattern), Locale.ROOT).format(Date(issued * 1000)))
        return lines.joinToString("\n")
    }

    fun request(config: String): JSONObject = JSONObject().put("existing", if (config.isEmpty()) JSONObject() else JSONObject(config))
}
