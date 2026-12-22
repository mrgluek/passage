package info.gluek.passage

import org.json.JSONObject
import org.junit.Assert.assertEquals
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
    fun ladderRowsAreNotCountedAsChecks() {
        assertEquals("1 ok, 0 failed", StatusText.diagnosisSummary(diagnosis))
    }

    @Test
    fun ladderWordsComeFromTheCore() {
        assertEquals(listOf("Extended diagnostics, by path:", "Direct: nothing passed"), StatusText.ladderLines(diagnosis))
        assertTrue(StatusText.ladderLines(JSONObject("""{"rows":[]}""")).isEmpty())
    }
}
