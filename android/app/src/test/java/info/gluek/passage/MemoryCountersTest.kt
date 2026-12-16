package info.gluek.passage

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class MemoryCountersTest {
    @Before fun fresh() = MemoryCounters.reset()

    @Test fun recreationKeepsOneLiveScreen() {
        repeat(30) {
            MemoryCounters.mainCreated()
            if (it > 0) MemoryCounters.mainDestroyed()
        }
        assertEquals(1, MemoryCounters.mainLive)
        assertEquals(30, MemoryCounters.mainCreatedTotal)
    }

    @Test fun liveNeverGoesBelowZero() {
        MemoryCounters.mainDestroyed()
        assertEquals(0, MemoryCounters.mainLive)
    }

    @Test fun reportKeys() {
        MemoryCounters.mainCreated()
        val j = MemoryCounters.addTo(JSONObject().put("pss_kb", 1))
        assertEquals(1, j.getInt("pss_kb"))
        assertEquals(1, j.getInt("main_screens_live"))
        assertEquals(1, j.getInt("main_screens_created"))
        assertTrue(j.getLong("java_heap_used_kb") > 0)
        assertTrue(j.getLong("java_heap_max_kb") >= j.getLong("java_heap_used_kb"))
    }
}
