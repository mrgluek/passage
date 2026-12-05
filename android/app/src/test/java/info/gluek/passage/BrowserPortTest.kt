package info.gluek.passage

import java.io.File
import java.util.TimeZone
import javax.xml.parsers.DocumentBuilderFactory
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class BrowserPortTest {
    @Test fun configHasLoopbackListenerOnlyWhenEnabled() {
        val config = JSONObject().put("listen", "127.0.0.1:20001").put("browser_listen", "stale")
        BrowserPort.configure(config, true, 20002)
        assertEquals("127.0.0.1:20002", config.getString("browser_listen"))
        assertEquals("127.0.0.1:20001", config.getString("listen"))
        BrowserPort.configure(config, false, 20002)
        assertFalse(config.has("browser_listen"))
        BrowserPort.configure(config, true, 0)
        assertFalse(config.has("browser_listen"))
    }

    @Test fun portIsChosenInRangeAndAvoidsTheOthers() {
        val taken = setOf(20000, 20001, 20002)
        val port = WhatsApp.choosePort(taken, 0) { true }
        assertEquals(20003, port)
        assertTrue(port in 20000..32767)
    }

    @Test fun statusReadsCountersAndNeverNamesSites() {
        val json = JSONObject("""{"addr":"127.0.0.1:20500","pac":"http://127.0.0.1:20500/proxy.pac","hosts":12,"open":1,"total":7,"last_ok":"2026-12-05T10:15:30.5Z"}""")
        val s = BrowserPort.status(json, TimeZone.getTimeZone("UTC"))!!
        assertEquals(BrowserPort.Status(20500, 12, 7, "10:15"), s)
        assertEquals("", BrowserPort.status(JSONObject("""{"addr":"127.0.0.1:20500","hosts":1}"""))!!.lastOk)
        assertNull(BrowserPort.status(null))
    }

    @Test fun stringsExistInBothLanguages() {
        val keys = listOf("browser_heading", "browser_switch", "browser_help", "browser_address", "browser_copy", "browser_copied",
            "browser_not_listening", "status_browser", "status_browser_none")
        for (locale in listOf("values", "values-ru")) {
            val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(File("src/main/res/$locale/strings.xml"))
            val names = (0 until doc.getElementsByTagName("string").length).map {
                doc.getElementsByTagName("string").item(it).attributes.getNamedItem("name").nodeValue
            }.toSet()
            assertTrue("$locale", names.containsAll(keys))
        }
    }
}
