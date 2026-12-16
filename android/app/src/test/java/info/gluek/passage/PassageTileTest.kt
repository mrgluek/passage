package info.gluek.passage

import android.service.quicksettings.Tile
import android.content.Intent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PassageTileTest {
    @Test
    fun mapsStateToTile() {
        assertEquals(Tile.STATE_ACTIVE, PassageTileService.state(active = true, hasLink = true))
        assertEquals(Tile.STATE_ACTIVE, PassageTileService.state(active = true, hasLink = false))
        assertEquals(Tile.STATE_INACTIVE, PassageTileService.state(active = false, hasLink = true))
        assertEquals(Tile.STATE_UNAVAILABLE, PassageTileService.state(active = false, hasLink = false))
    }

    @Test
    fun choosesSubtitle() {
        assertEquals("Connecting", PassageTileService.subtitle(true, true, "Connecting", "Off", "Setup"))
        assertEquals("Off", PassageTileService.subtitle(true, true, null, "Off", "Setup"))
        assertEquals("Off", PassageTileService.subtitle(false, true, "Stale", "Off", "Setup"))
        assertEquals("Setup", PassageTileService.subtitle(false, false, null, "Off", "Setup"))
    }

    @Test
    fun tileFallbackStartsOnlyAStoppedConfiguredProxy() {
        assertTrue(TileStartActivity.startWanted(active = false, hasLink = true))
        assertFalse(TileStartActivity.startWanted(active = true, hasLink = true))
        assertFalse(TileStartActivity.startWanted(active = false, hasLink = false))
    }

    // Another app must not be able to start the proxy: the entry that starts
    // it is not exported, and the exported launcher reads no start request.
    @Test
    fun startEntryIsNotExported() {
        val manifest = java.io.File("src/main/AndroidManifest.xml").readText()
        fun activity(name: String) = Regex("<activity\\s[^>]*android:name=\"\\.$name\"[^>]*>", RegexOption.DOT_MATCHES_ALL).find(manifest)!!.value
        assertTrue(activity("TileStartActivity").contains("android:exported=\"false\""))
        assertFalse(activity("TileStartActivity").contains("intent-filter"))
        val main = java.io.File("src/main/java/info/gluek/passage/MainActivity.kt").readText()
        assertFalse(main.contains("start_proxy"))
    }

    @Test
    fun fallbackReachesMainActivityOverOtherScreens() {
        val flags = PassageTileService.OPEN_APP_FLAGS
        assertTrue(flags and Intent.FLAG_ACTIVITY_NEW_TASK != 0)
        assertTrue(flags and Intent.FLAG_ACTIVITY_REORDER_TO_FRONT != 0)
        assertTrue(flags and Intent.FLAG_ACTIVITY_CLEAR_TOP == 0)
        assertTrue(flags and Intent.FLAG_ACTIVITY_SINGLE_TOP != 0)
    }
}
