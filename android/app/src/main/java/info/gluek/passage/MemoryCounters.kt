package info.gluek.passage

import org.json.JSONObject
import java.util.concurrent.atomic.AtomicInteger

/** Java heap and main screen counts for the report: tells garbage from kept screens. */
object MemoryCounters {
    private val live = AtomicInteger()
    private val created = AtomicInteger()

    fun mainCreated() {
        live.incrementAndGet()
        created.incrementAndGet()
    }

    fun mainDestroyed() {
        live.updateAndGet { (it - 1).coerceAtLeast(0) }
    }

    val mainLive: Int get() = live.get()
    val mainCreatedTotal: Int get() = created.get()

    fun reset() {
        live.set(0)
        created.set(0)
    }

    fun addTo(out: JSONObject, runtime: Runtime = Runtime.getRuntime()): JSONObject = out
        .put("java_heap_used_kb", (runtime.totalMemory() - runtime.freeMemory()) / 1024)
        .put("java_heap_max_kb", runtime.maxMemory() / 1024)
        .put("main_screens_live", live.get())
        .put("main_screens_created", created.get())
}
