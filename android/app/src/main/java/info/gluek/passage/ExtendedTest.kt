package info.gluek.passage

import android.content.Context

/**
 * The extended diagnostics run. It takes minutes, so it belongs to the
 * process rather than the screen: a recreated or reopened screen finds it.
 */
object ExtendedTest {
    /** [table] goes into the report, [lines] are the ladder by path. */
    class Result(val table: String, val lines: List<String>)

    @Volatile var running = false
        private set
    @Volatile var stopping = false
        private set
    @Volatile var result: Result? = null
    private var lang = "en"

    /** Starts a run unless one is going on. Call on the main thread. */
    fun start(context: Context) {
        if (running) return
        running = true
        stopping = false
        result = null
        lang = context.resources.configuration.locales[0].language
        val app = context.applicationContext
        Thread({
            result = try {
                Native.beginExtendedTest()
                // A stop may have come before there was a run to stop.
                if (stopping) Native.stopExtendedTest()
                val d = Native.json(Native.runExtendedTest(lang.toByteArray(Charsets.UTF_8)))
                Diagnostics.event("network test: ${StatusText.diagnosisSummary(d)}")
                val table = StatusText.diagnosis(AppLanguage.localizedContext(app), d)
                Result(table, StatusText.ladderLines(d).ifEmpty { listOf(table) })
            } catch (e: Throwable) {
                Diagnostics.error("extended network test failed", e)
                val message = Diagnostics.redact(e.message ?: e.toString())
                Result(message, listOf(message))
            }
            running = false
        }, "passage-extended-test").start()
    }

    /** What the run is doing, "" when unknown. Not for the main thread. */
    fun progress(): String = try {
        Native.json(Native.extendedProgress(lang.toByteArray(Charsets.UTF_8))).optString("text")
    } catch (_: Throwable) {
        ""
    }

    /** Ends the run; its result has what was measured. Not for the main thread. */
    fun stop() {
        Native.stopExtendedTest()
    }

    /** Call before [stop], on the main thread, so the screen says so at once. */
    fun markStopping() {
        stopping = true
    }
}
