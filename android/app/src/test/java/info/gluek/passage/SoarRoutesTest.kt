package info.gluek.passage

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SoarRoutesTest {
    private fun status(vararg routes: String) = JSONObject("""{"tunnels":[${routes.joinToString(",")}]}""")

    @Test
    fun onlyAnUpSoarRouteIsInUse() {
        assertFalse(SoarRoutes.inUse(null))
        assertFalse(SoarRoutes.inUse(JSONObject()))
        assertFalse(SoarRoutes.inUse(status("""{"id":"a","type":"iroh","state":"up"}""", """{"id":"dns-a","type":"soar","state":"idle"}""")))
        assertTrue(SoarRoutes.inUse(status("""{"id":"dns-a","type":"soar","state":"up"}""")))
    }

    @Test
    fun describesUpRoutesAndRoutesWithOpenStreams() {
        val mixed = status(
            """{"id":"a","type":"iroh","state":"up"}""",
            """{"id":"dns-a","type":"soar","state":"up","streams":2}""",
            """{"id":"dns-b","type":"soar","state":"up"}""",
            """{"id":"dns-c","type":"soar","state":"failed","streams":1}""",
            """{"id":"dns-d","type":"soar","state":"idle"}""",
        )
        assertEquals(", dns-a streams=2, dns-b streams=0, dns-c failed streams=1", SoarRoutes.describe(mixed))
        assertEquals("", SoarRoutes.describe(null))
        assertEquals("", SoarRoutes.describe(status("""{"id":"dns-d","type":"soar","state":"idle"}""")))
    }
}
