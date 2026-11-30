package info.gluek.passage

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test

class AboutInfoTest {
    private fun row(vararg parts: JSONObject) = JSONObject().put("parts", JSONArray(parts.toList()))
    private fun text(s: String) = JSONObject().put("text", s)
    private fun link(s: String, url: String) = JSONObject().put("text", s).put("url", url)

    @Test fun plainJoinsTheRowParts() {
        val rows = JSONArray()
            .put(row(text("Passage 1.2.3 (build 123)")))
            .put(row(text("Used: "), link("soar v0.2.4", "https://example.org/soar"), text("; "), link("dumbpipe-over-chatmail not found", "https://example.org/helper")))
            .put(row(JSONObject().put("text", "Open-source licenses").put("action", "licenses")))
        assertEquals(
            listOf("Passage 1.2.3 (build 123)", "Used: soar v0.2.4; dumbpipe-over-chatmail not found", "Open-source licenses"),
            AboutInfo.plain(rows),
        )
    }

    @Test fun plainOfRowWithoutPartsIsEmpty() {
        assertEquals(listOf(""), AboutInfo.plain(JSONArray().put(JSONObject())))
    }
}
