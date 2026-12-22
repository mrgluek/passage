package info.gluek.passage

import android.app.ActivityOptions
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.Random
import kotlin.concurrent.thread
import java.security.MessageDigest

/** Checks for, downloads and installs new versions; the work is in the core. */
object Updater {
    /** Opens the main screen with the update card, even if the user put it aside. */
    const val ACTION_SHOW = "info.gluek.passage.SHOW_UPDATES"
    private const val CHANNEL = "updates"
    private const val NOTIFICATION_ID = 2
    private const val CHECK_INTERVAL_MS = 20 * 3_600_000L
    private const val CHECK_JITTER_MS = 8 * 3_600_000L

    data class Offer(val version: String, val name: String, val size: Long, val sha256: String)

    // Survives leaving the screen: a download goes on meanwhile.
    @Volatile var offer: Offer? = null
    @Volatile var checking = false
    @Volatile var checked = false
    @Volatile var downloading = false
    /** The downloaded file is being checked against the signed hash. */
    @Volatile var verifying = false
    @Volatile var ready: File? = null
    @Volatile var error: String? = null
    @Volatile var detail: String? = null

    fun begin() {
        error = null
        detail = null
    }

    fun fail(message: String, cause: Throwable) {
        error = message
        detail = cause.message ?: cause.toString()
        Diagnostics.event("update failed: $detail")
    }

    /** The newer version last found, after an app restart too. */
    fun pending(context: Context): String? =
        Settings(context).availableVersion.takeIf { canUpdate && newer(it, version(context)) }

    /** [enabled], asked once. */
    val canUpdate by lazy { enabled() }

    @Volatile
    private var cancelRequested = false

    fun snapshot(context: Context) = UpdateFlow.Snapshot(
        checking = checking,
        downloading = downloading,
        verifying = verifying,
        ready = ready != null,
        failed = error != null,
        checked = checked,
        available = offer?.version ?: pending(context),
    )

    /** Stops a running download; it then ends without an error. */
    fun cancel() {
        cancelRequested = true
        Native.updateCancel()
        UpdateDebug.cancel()
    }

    /** Looks for a newer version off the main thread; [done] runs on that thread. */
    fun startCheck(context: Context, done: () -> Unit) {
        if (checking || downloading) return
        val app = context.applicationContext
        begin()
        checking = true
        thread(name = "passage-update-check") {
            val outcome = runCatching { check(app) }
            checking = false
            checked = true
            outcome.exceptionOrNull()?.let { fail(app.getString(R.string.update_check_failed), it) }
            done()
        }
    }

    /**
     * Downloads and verifies the offered file off the main thread. After an app
     * restart only the version is known, so the release is looked up first.
     */
    fun startDownload(context: Context, done: () -> Unit) {
        if (checking || downloading) return
        val app = context.applicationContext
        begin()
        cancelRequested = false
        downloading = true
        thread(name = "passage-update-download") {
            val outcome = runCatching {
                // A cancel that arrives while the release is still being looked up must not start the transfer.
                (offer ?: check(app).also { checked = true })?.takeUnless { cancelRequested }?.let { if (UpdateDebug.active) UpdateDebug.download(app, it) else download(app, it) }
            }
            downloading = false
            ready = outcome.getOrNull()
            outcome.exceptionOrNull()?.takeIf { "canceled" !in (it.message ?: "") }?.let {
                fail(app.getString(R.string.update_download_failed), it)
            }
            done()
        }
    }

    /** Bytes done and total of the running download; total is 0 while unknown. */
    fun progress(): Pair<Long, Long> {
        UpdateDebug.progress?.let { return it }
        return try {
            val p = Native.json(Native.updateProgress())
            p.optLong("done") to p.optLong("total")
        } catch (_: Throwable) {
            0L to 0L
        }
    }

    /** Hands the verified file to Android; a failure shows as an error. */
    fun installReady(context: Context) {
        val apk = ready ?: return
        begin()
        try {
            install(context, apk)
        } catch (e: Exception) {
            fail(context.getString(R.string.update_install_failed), e)
        }
    }

    /** Compares dotted numbers; anything after them, like -beta1, is ignored. */
    internal fun newer(a: String, b: String): Boolean {
        fun parts(v: String) = v.substringBefore('-').split('.').map { it.toIntOrNull() ?: 0 }
        val x = parts(a)
        val y = parts(b)
        for (i in 0 until maxOf(x.size, y.size)) {
            val p = x.getOrElse(i) { 0 }
            val q = y.getOrElse(i) { 0 }
            if (p != q) return p > q
        }
        return false
    }

    /** This build can update itself: it has the update key. */
    fun enabled(): Boolean = try {
        Native.json(Native.versions()).optString("updates").isNotEmpty()
    } catch (_: Throwable) {
        false
    }

    /** The release file for this phone: the first ABI that has one. */
    private fun target(): String = Build.SUPPORTED_ABIS
        .firstNotNullOfOrNull { mapOf("arm64-v8a" to "arm64", "armeabi-v7a" to "armv7", "x86_64" to "x86_64")[it] } ?: "arm64"

    fun version(context: Context): String =
        context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: ""

    /** Waits for the newer release, or null when this is the latest one. */
    fun check(context: Context): Offer? {
        val request = JSONObject().put("version", version(context)).put("target", target())
            .put("sources", linkSources(context))
        val out = try {
            Native.json(Native.updateCheck(request.toString().toByteArray(Charsets.UTF_8))).also { reply ->
                reply.optString("error").takeIf { it.isNotEmpty() }?.let { throw IllegalStateException(it) }
            }
        } catch (e: Throwable) {
            StaleNotices.checkFailed()
            throw e
        }
        val file = out.optJSONObject("file")
        val found = file?.let { Offer(out.getString("version"), it.getString("name"), it.getLong("size"), it.getString("sha256")) }
        if (found != offer) ready = null
        offer = found
        Settings(context).availableVersion = found?.version ?: ""
        StaleNotices.checked(context, found?.version ?: "")
        return found
    }

    private fun linkSources(context: Context): JSONArray {
        val config = Settings(context).routesConfig
        if (config.isEmpty()) return JSONArray()
        return try {
            JSONObject(config).optJSONArray("update_sources") ?: JSONArray()
        } catch (_: Exception) {
            JSONArray()
        }
    }

    private fun directory(context: Context) = File(context.cacheDir, "update")

    /** Waits until the file is complete. Other versions' files are removed. */
    fun download(context: Context, offer: Offer): File {
        val dir = directory(context).apply { mkdirs() }
        val dest = File(dir, offer.name)
        dir.listFiles()?.filter { !it.name.startsWith(offer.name) }?.forEach { it.delete() }
        if (whileVerifying { verified(dest, offer) }) return dest
        dest.delete()
        val out = Native.json(Native.updateDownload(dest.path.toByteArray(Charsets.UTF_8)))
        out.optString("error").takeIf { it.isNotEmpty() }?.let { throw IllegalStateException(it) }
        // A newer release came out since the check: the router downloaded that one.
        val file = out.optJSONObject("file")
        if (file != null && out.optString("version").isNotEmpty() && (out.getString("version") != offer.version || file.getString("sha256") != offer.sha256)) {
            val fresh = Offer(out.getString("version"), file.getString("name"), file.getLong("size"), file.getString("sha256"))
            val moved = File(dir, fresh.name)
            if (moved != dest) { // same name, new hash: the file is already in place
                moved.delete()
                check(dest.renameTo(moved)) { "Invalid update file" }
            }
            this.offer = fresh
            Settings(context).availableVersion = fresh.version
            check(whileVerifying { verified(moved, fresh) }) { "Invalid update file" }
            return moved
        }
        check(whileVerifying { verified(dest, offer) }) { "Invalid update file" }
        return dest
    }

    internal fun <T> whileVerifying(block: () -> T): T {
        verifying = true
        try {
            return block()
        } finally {
            verifying = false
        }
    }

    internal fun verified(file: File, offer: Offer): Boolean {
        if (!file.isFile || file.length() != offer.size) return false
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                digest.update(buffer, 0, n)
            }
        }
        val sum = digest.digest().joinToString("") { "%02x".format(it.toInt() and 0xff) }
        return sum.equals(offer.sha256, ignoreCase = true)
    }

    fun clear(context: Context) {
        directory(context).deleteRecursively()
    }

    /**
     * Hands the APK to Android, which asks the user. The answer comes to
     * InstallResultActivity, the only place that trusts its extras.
     */
    fun install(context: Context, apk: File) {
        val installer = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
            .apply { setAppPackageName(context.packageName); setSize(apk.length()) }
        val id = installer.createSession(params)
        installer.openSession(id).use { session ->
            apk.inputStream().use { input ->
                session.openWrite("update.apk", 0, apk.length()).use { output ->
                    input.copyTo(output)
                    session.fsync(output)
                }
            }
            val result = Intent(context, InstallResultActivity::class.java)
            // Mutable: the installer adds the outcome to this intent.
            val flags = PendingIntent.FLAG_UPDATE_CURRENT or
                if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0
            // Android requires the system to send the answer before starting.
            val options = if (Build.VERSION.SDK_INT >= 34) ActivityOptions.makeBasic()
                .setPendingIntentCreatorBackgroundActivityStartMode(ActivityOptions.MODE_BACKGROUND_ACTIVITY_START_ALLOWED)
                .toBundle() else null
            session.commit(PendingIntent.getActivity(context, id, result, flags, options).intentSender)
        }
    }

    fun due(context: Context): Boolean {
        val settings = Settings(context)
        return settings.updateChecks && System.currentTimeMillis() >= settings.nextUpdateCheck
    }

    /** The daily check waits for a reply, so it runs off the service's worker. */
    fun checkNow(context: Context) {
        val settings = Settings(context)
        settings.nextUpdateCheck = System.currentTimeMillis() + CHECK_INTERVAL_MS + Random().nextInt(CHECK_JITTER_MS.toInt())
        if (!enabled()) return
        try {
            val offer = check(context) ?: return
            Diagnostics.event("update available: ${offer.version}")
            if (settings.notifiedVersion != offer.version) {
                notify(context, offer)
                settings.notifiedVersion = offer.version
            }
        } catch (e: Throwable) {
            Diagnostics.event("update check failed: ${e.message}")
        }
    }

    private fun notify(context: Context, offer: Offer) {
        val localized = AppLanguage.localizedContext(context)
        post(context, localized.getString(R.string.update_available, offer.version), localized.getString(R.string.update_tap), quiet = false)
    }

    /** The 14-day reminder: the same channel and place, without sound. */
    fun notifyBehind(context: Context, days: Int, version: String) {
        val localized = AppLanguage.localizedContext(context)
        post(context, localized.resources.getQuantityString(R.plurals.stale_behind_title, days, days),
            localized.getString(R.string.stale_behind_text, version), quiet = true)
    }

    private fun post(context: Context, title: String, text: String, quiet: Boolean) {
        val localized = AppLanguage.localizedContext(context)
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val b = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            if (nm.getNotificationChannel(CHANNEL) == null) {
                nm.createNotificationChannel(NotificationChannel(CHANNEL, localized.getString(R.string.updates_label), NotificationManager.IMPORTANCE_DEFAULT))
            }
            Notification.Builder(context, CHANNEL)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(context)
        }
        val open = PendingIntent.getActivity(
            context, 2, Intent(context, MainActivity::class.java).setAction(ACTION_SHOW).addFlags(PassageTileService.OPEN_APP_FLAGS),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        b.setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(open)
            .setAutoCancel(true)
        if (quiet) {
            // The channel keeps its importance; a group whose summary would alert stays silent.
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                b.setGroup("quiet").setGroupAlertBehavior(Notification.GROUP_ALERT_SUMMARY)
            } else {
                @Suppress("DEPRECATION")
                b.setPriority(Notification.PRIORITY_LOW)
            }
        }
        nm.notify(NOTIFICATION_ID, b.build())
    }
}
