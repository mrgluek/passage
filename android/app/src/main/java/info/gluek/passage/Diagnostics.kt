package info.gluek.passage

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.content.Context
import android.os.Build
import android.os.Debug
import android.os.Process
import android.util.AtomicFile
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetAddress
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/** Bounded, local history that survives router and process restarts. */
object Diagnostics {
    private const val MAX_EVENTS = 256
    private var file: AtomicFile? = null
    private var history = JSONObject()
    private var version = "?"
    private val routerHistory = RouterHistory()

    @Synchronized
    fun init(context: Context) {
        version = try {
            context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: "?"
        } catch (_: Exception) {
            "?"
        }
        file = AtomicFile(File(context.filesDir, "diagnostics.json"))
        history = try {
            JSONObject(file!!.openRead().bufferedReader(Charsets.UTF_8).use { it.readText() }).also {
                it.remove("battery")
                val events = it.optJSONArray("events") ?: return@also
                for (i in 0 until events.length()) {
                    val event = events.optJSONObject(i) ?: continue
                    val message = event.optString("msg")
                    val neutral = neutralHistoryMessage(message)
                    if (neutral != message) event.put("msg", neutral)
                }
            }
        } catch (_: Exception) {
            JSONObject()
        }
    }

    @Synchronized
    fun event(message: String) {
        record(entry(message))
    }

    @Synchronized
    fun routerEvents(status: JSONObject?) {
        val events = status?.optJSONArray("events") ?: return
        val selected = routerHistory.select((0 until events.length()).map { i ->
            val event = events.getJSONObject(i)
            event.optString("t") to event.optString("msg")
        })
        for ((time, message) in selected) record(entry(neutralHistoryMessage(message)).put("t", time))
    }

    @Synchronized
    fun error(message: String, error: Throwable, fatal: Boolean = false) {
        try {
            val item = entry("$message: ${error.javaClass.name}: ${error.message.orEmpty()}")
                .put("detail", redact(error.stackTraceToString()).take(8192))
            if (fatal) history.put("last_crash", item)
            record(item)
        } catch (_: Throwable) {
            // Recording an error must not replace the original failure.
        }
    }

    fun collectExits(context: Context) {
        if (Build.VERSION.SDK_INT < 30) return
        try {
            val manager = context.getSystemService(ActivityManager::class.java)
            val exits = JSONArray()
            for (exit in manager.getHistoricalProcessExitReasons(context.packageName, 0, 16)) {
                if (exit.processName != context.packageName) continue
                exits.put(JSONObject()
                    .put("t", timestamp(exit.timestamp))
                    .put("pid", exit.pid)
                    .put("reason", exit.reason)
                    .put("reason_name", exitReason(exit.reason))
                    .put("status", exit.status)
                    .put("description", redact(exit.description.orEmpty()).take(1024))
                    .also { addExitMemory(it, exit.importance, exit.pss, exit.rss) })
                if (exits.length() == 8) break
            }
            synchronized(this) {
                history.put("process_exits", exits)
                save()
            }
        } catch (e: Exception) {
            error("process exit history unavailable", e)
        }
    }

    /**
     * What the process was and held when it died: [importance] is Android's
     * RunningAppProcessInfo value (125 a foreground service, 400 cached),
     * [pss] and [rss] the system's last sample in KB, 0 when it has none.
     */
    internal fun addExitMemory(out: JSONObject, importance: Int, pss: Long, rss: Long): JSONObject = out
        .put("importance", importance)
        .put("pss_kb", pss)
        .put("rss_kb", rss)

    @Synchronized
    fun snapshot(): JSONObject = try {
        JSONObject(history.toString())
    } catch (_: Exception) {
        JSONObject()
    }

    fun text(context: Context): String {
        val events = snapshot().optJSONArray("events") ?: return ""
        return buildString {
            append('\n').append(context.getString(R.string.diagnostic_events)).append('\n')
            for (i in (events.length() - 32).coerceAtLeast(0) until events.length()) {
                val e = events.getJSONObject(i)
                append("  ${StatusText.clock(e.optString("t"))} [${e.optInt("pid")}] ${e.optString("msg")}\n")
            }
        }
    }

    fun device(): JSONObject = JSONObject()
        .put("manufacturer", Build.MANUFACTURER)
        .put("model", Build.MODEL)
        .put("android", Build.VERSION.RELEASE)
        .put("sdk", Build.VERSION.SDK_INT)
        .put("build", Build.DISPLAY)
        .put("supported_abis", JSONArray(Build.SUPPORTED_ABIS.toList()))
        .put("process_64_bit", Process.is64Bit())
        .put("memory", memory())

    /** This process's own memory in KB: the total and its native (Go) and Java parts. */
    private fun memory(): JSONObject {
        val out = JSONObject()
        try {
            val info = Debug.MemoryInfo()
            Debug.getMemoryInfo(info)
            out.put("pss_kb", info.totalPss)
                .put("native_pss_kb", info.nativePss)
                .put("dalvik_pss_kb", info.dalvikPss)
        } catch (_: Throwable) {
        }
        MemoryCounters.addTo(out)
        return out
    }

    private fun entry(message: String): JSONObject = JSONObject()
        .put("t", timestamp(System.currentTimeMillis()))
        .put("pid", Process.myPid())
        .put("version", version)
        .put("msg", redact(message).take(1024))

    private fun record(item: JSONObject) {
        try {
            val old = history.optJSONArray("events") ?: JSONArray()
            val events = JSONArray()
            for (i in (old.length() - MAX_EVENTS + 1).coerceAtLeast(0) until old.length()) {
                events.put(old.getJSONObject(i))
            }
            events.put(item)
            history.put("events", events)
            save()
        } catch (_: Exception) {
        }
    }

    private fun save() {
        val target = file ?: return
        var stream: java.io.FileOutputStream? = null
        try {
            stream = target.startWrite()
            stream.write(history.toString().toByteArray(Charsets.UTF_8))
            target.finishWrite(stream)
        } catch (_: Exception) {
            target.failWrite(stream)
        }
    }

    private val link = Regex("""[A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>]+""")
    private val secret = Regex("""(?i)(\b(?:read_key|invite|signer|key|pass(?:word)?|user(?:name)?|ticket|zone|link|secret|credentials?|token|endpoint|dial_ip|sni|sources)"?[ \t]*[:=][ \t]*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\[[^\]\r\n]*\]|[^,\r\n}\]"`]+)""")
    private val localEndpoint = Regex("""(?:\[[0-9a-fA-F:.]+(?:%[^\]\s]+)?\]|[0-9]+(?:\.[0-9]+){3}):[0-9]+[ \t]*->""")
    private val address = Regex("""(?:->[ \t]*)?(?:\[[0-9a-fA-F:.]+(?:%[^\]\s]+)?\](?::[0-9]+)?|[0-9]+(?:\.[0-9]+){3}(?::[0-9]+)?|[0-9a-fA-F]*:[0-9a-fA-F:.]+(?:%[\w.-]+)?)""")

    fun redactSecrets(text: String): String = text.replace(secret, "$1[redacted]").replace(link, "[link]")

    fun redact(text: String): String = reportText(redactSecrets(text), null)

    fun reportText(text: String, prefixes: List<NetInfo.Prefix>?): String {
        val masked = text.replace(localEndpoint, "[addr]->")
        return masked.replace(address) { match ->
            val token = match.value
            val remote = token.startsWith("->")
            val before = masked.getOrNull(match.range.first - 1)
            val after = masked.getOrNull(match.range.last + 1)
            if (!remote && (isAddressWord(before) || before == '.') || isAddressWord(after) ||
                after == '.' && isAddressWord(masked.getOrNull(match.range.last + 2))) return@replace token
            val endpoint = token.removePrefix("->").trim()
            val host = when {
                endpoint.startsWith("[") -> endpoint.substringAfter('[').substringBefore(']')
                endpoint.count { it == ':' } == 1 && '.' in endpoint -> endpoint.substringBefore(':')
                else -> endpoint
            }.substringBefore('%')
            val trimmed = host.trimEnd('.')
            var suffix = host.substring(trimmed.length)
            val ip = numericAddress(trimmed) ?: if (trimmed.endsWith(':')) {
                suffix = ":$suffix"
                numericAddress(trimmed.dropLast(1))
            } else null
            if (ip != null && (prefixes?.any { it.contains(ip) } ?: !remote)) {
                (if (remote) "->[addr]" else "[addr]") + suffix
            } else token
        }
    }

    private fun isAddressWord(c: Char?): Boolean = c != null && (c.isLetterOrDigit() || c == '_' || c == '-')

    private fun numericAddress(host: String): InetAddress? {
        if (host.count { it == ':' } >= 2) return runCatching { InetAddress.getByName(host) }.getOrNull()
        val octets = host.split('.')
        if (octets.size != 4) return null
        val bytes = ByteArray(4)
        for ((i, octet) in octets.withIndex()) {
            val n = octet.toIntOrNull()?.takeIf { it in 0..255 } ?: return null
            bytes[i] = n.toByte()
        }
        return InetAddress.getByAddress(bytes)
    }

    private fun exitReason(reason: Int): String = when (reason) {
        ApplicationExitInfo.REASON_EXIT_SELF -> "exit self"
        ApplicationExitInfo.REASON_SIGNALED -> "signal"
        ApplicationExitInfo.REASON_LOW_MEMORY -> "low memory"
        ApplicationExitInfo.REASON_CRASH -> "Java crash"
        ApplicationExitInfo.REASON_CRASH_NATIVE -> "native crash"
        ApplicationExitInfo.REASON_ANR -> "not responding"
        ApplicationExitInfo.REASON_INITIALIZATION_FAILURE -> "initialization failure"
        ApplicationExitInfo.REASON_PERMISSION_CHANGE -> "permission change"
        ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE -> "resource usage"
        ApplicationExitInfo.REASON_USER_REQUESTED -> "user requested"
        ApplicationExitInfo.REASON_USER_STOPPED -> "user stopped"
        ApplicationExitInfo.REASON_DEPENDENCY_DIED -> "dependency died"
        ApplicationExitInfo.REASON_PACKAGE_UPDATED -> "app updated"
        ApplicationExitInfo.REASON_PACKAGE_STATE_CHANGE -> "app state changed"
        ApplicationExitInfo.REASON_FREEZER -> "freezer"
        else -> "other"
    }

    private fun timestamp(time: Long): String =
        SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.ROOT).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(Date(time))
}
