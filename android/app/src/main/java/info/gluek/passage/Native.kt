package info.gluek.passage

import org.json.JSONObject

/**
 * JNI surface of libpassage.so (core/cmd/libpassage): the router. Text
 * crosses as UTF-8 bytes; every call that returns bytes returns JSON, errors
 * as {"error": "..."}.
 */
object Native {
    init {
        System.loadLibrary("passage")
    }

    @JvmStatic external fun parseLink(link: ByteArray): ByteArray
    @JvmStatic external fun importLink(request: ByteArray): ByteArray
    @JvmStatic external fun refreshSubscriptions(request: ByteArray): ByteArray
    @JvmStatic external fun shareSubscription(request: ByteArray): ByteArray
    @JvmStatic external fun removeSubscription(request: ByteArray): ByteArray
    @JvmStatic external fun start(config: ByteArray): ByteArray
    @JvmStatic external fun stop()
    @JvmStatic external fun status(events: Int): ByteArray
    @JvmStatic external fun setMode(mode: ByteArray): ByteArray
    @JvmStatic external fun resetStrategies(): ByteArray
    @JvmStatic external fun ownSites(request: ByteArray): ByteArray
    @JvmStatic external fun networkChanged()
    @JvmStatic external fun recheck()
    @JvmStatic external fun diagnose(): ByteArray
    @JvmStatic external fun beginExtendedTest()
    @JvmStatic external fun runExtendedTest(lang: ByteArray): ByteArray
    @JvmStatic external fun extendedProgress(lang: ByteArray): ByteArray
    @JvmStatic external fun stopExtendedTest()
    @JvmStatic external fun extendedPlan(request: ByteArray): ByteArray
    @JvmStatic external fun otherAddresses(): ByteArray
    @JvmStatic external fun versions(): ByteArray
    @JvmStatic external fun about(request: ByteArray): ByteArray
    @JvmStatic external fun updateCheck(request: ByteArray): ByteArray
    @JvmStatic external fun updateDownload(dest: ByteArray): ByteArray
    @JvmStatic external fun updateProgress(): ByteArray
    @JvmStatic external fun updateCancel()

    fun json(out: ByteArray): JSONObject = JSONObject(String(out, Charsets.UTF_8))

    fun parse(link: String): JSONObject = json(parseLink(link.trim().toByteArray(Charsets.UTF_8)))

    fun status(): JSONObject = json(status(40))
}
