package info.gluek.passage

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class OwnSitesTest {
    private val edit = OwnSitesUi.parse(JSONObject(
        """{"own":["example.org","example.net","example.edu"],"max":50,"rows":[
            {"num":1,"host":"example.org","name":"example.org"},
            {"num":2,"host":"example.net","name":"example.net","listed":true},
            {"num":3,"host":"example.edu","name":"example.edu","apps":true}]}"""))

    @Test
    fun readsTheCoreAnswer() {
        assertEquals(listOf("example.org", "example.net", "example.edu"), edit.list)
        assertEquals(OwnSitesUi.Row(2, "example.net", "example.net", true, false), edit.rows[1])
        assertEquals(50, edit.max)
        assertEquals("", edit.error)
    }

    @Test
    fun notes() {
        val (mine, listed, apps) = edit.rows
        assertEquals(R.string.own_site_apps, OwnSitesUi.note(apps, mapOf(3 to "direct")))
        assertNull(OwnSitesUi.note(mine, null))
        assertEquals(R.string.own_site_listed, OwnSitesUi.note(listed, null))
        assertEquals(R.string.own_site_new, OwnSitesUi.note(mine, emptyMap()))
        for ((last, text) in mapOf(
            "smart" to R.string.own_site_smart, "direct" to R.string.own_site_direct,
            "stalled" to R.string.own_site_stalled, "failed" to R.string.own_site_failed)) {
            assertEquals(text, OwnSitesUi.note(mine, mapOf(1 to last)))
        }
    }

    @Test
    fun resultsNeedARunningRouter() {
        assertNull(OwnSitesUi.results(JSONObject("""{"running":false}""")))
        assertEquals(mapOf(3 to "smart"), OwnSitesUi.results(JSONObject(
            """{"running":true,"own_sites":[{"num":3,"last":"smart"}]}""")))
        assertEquals(emptyMap<Int, String>(), OwnSitesUi.results(JSONObject("""{"running":true}""")))
    }
}
