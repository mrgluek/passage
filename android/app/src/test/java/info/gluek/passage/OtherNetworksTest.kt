package info.gluek.passage

import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class OtherNetworksTest {
    private fun text(locale: String): StatusText.OtherText {
        val nodes = DocumentBuilderFactory.newInstance().newDocumentBuilder()
            .parse(File("src/main/res/$locale/strings.xml")).getElementsByTagName("string")
        val strings = (0 until nodes.length).associate { i ->
            val node = nodes.item(i)
            node.attributes.getNamedItem("name").nodeValue to node.textContent
        }
        return StatusText.OtherText(strings.getValue("other_title"), strings.getValue("other_row"),
            strings.getValue("other_more"), strings.getValue("other_local_title"))
    }

    private fun status(count: Int, more: Int): JSONObject {
        val rows = JSONArray()
        for (i in 0 until count) {
            rows.put(JSONObject().put("net", "198.51.$i.0/24").put("port", 443).put("ok", 1).put("stalled", 2)
                .put("failed", 3).put("refused", 4).put("last", "2026-11-29T12:00:00Z"))
        }
        return JSONObject().put("other_networks", JSONObject().put("networks", rows).put("more", more))
    }

    @Test fun networkLinesListNetworksAndTheRest() {
        for (locale in listOf("values", "values-ru")) {
            val lines = StatusText.otherNetworkLines(text(locale), status(20, 7))
            assertEquals(22, lines.size)
            assertTrue(lines[1], lines[1].contains("198.51.0.0/24") && lines[1].contains("443"))
            assertTrue(lines[21], lines[21].contains("7"))
            assertFalse(lines.joinToString("\n").contains("198.51.0.1"))
        }
        assertTrue(StatusText.otherNetworkLines(text("values"), JSONObject()).isEmpty())
    }

    @Test fun localListShowsFullAddresses() {
        val rows = JSONArray().put(JSONObject().put("addr", "192.0.2.45").put("port", 5222).put("ok", 3)
            .put("stalled", 2).put("failed", 0).put("refused", 1).put("last", ""))
        for (locale in listOf("values", "values-ru")) {
            val out = StatusText.otherLocal(text(locale), rows)
            assertTrue(out, out.contains("192.0.2.45") && out.contains("5222"))
        }
        assertEquals("", StatusText.otherLocal(text("values"), JSONArray()))
    }
}
