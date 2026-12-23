package info.gluek.passage

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertTrue
import org.junit.Test

class ExtendedDiagnosticsTest {
    private val diagnosis = JSONObject(
        """{"rows":[
            {"kind":"canary","results":[{"ok":true},{"skip":true}]},
            {"kind":"ladder","results":[{"ok":false,"error":"cut"},{"skip":true}]}
        ],"ladder_text":["Extended diagnostics, by path:","Direct: nothing passed"]}""",
    )

    @Test
    fun stopDoesNotWaitOnTheCallersThread() {
        val done = CountDownLatch(1)
        var on: Thread? = null
        ExtendedTest.stop {
            on = Thread.currentThread()
            done.countDown()
        }
        assertTrue(ExtendedTest.stopping)
        assertTrue(done.await(5, TimeUnit.SECONDS))
        assertNotSame(Thread.currentThread(), on)
    }

    @Test
    fun ladderRowsAreNotCountedAsChecks() {
        assertEquals("1 ok, 0 failed", StatusText.diagnosisSummary(diagnosis))
    }

    @Test
    fun ladderWordsComeFromTheCore() {
        assertEquals(listOf("Extended diagnostics, by path:", "Direct: nothing passed"), StatusText.ladderLines(diagnosis))
        assertTrue(StatusText.ladderLines(JSONObject("""{"rows":[]}""")).isEmpty())
    }

    @Test
    fun theSwitchNeedsTestSources() {
        val none = ExtendedTest.parsePlan(JSONObject("""{"available":false,"info":"x"}"""))
        assertFalse(none.available)
        assertEquals("", none.info)
        assertFalse(ExtendedTest.parsePlan(JSONObject("""{"error":"no"}""")).available)
        val some = ExtendedTest.parsePlan(JSONObject("""{"available":true,"info":"What it costs","confirm":"Metered"}"""))
        assertTrue(some.available)
        assertEquals("What it costs", some.info)
        assertEquals("Metered", some.confirm)
    }
}
