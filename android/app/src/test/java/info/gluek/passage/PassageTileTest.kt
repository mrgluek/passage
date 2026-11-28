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
    fun tileStartOnlyForFreshLaunch() {
        assertTrue(MainActivity.tileStartWanted(requested = true, recreated = false, active = false, hasLink = true))
        assertFalse(MainActivity.tileStartWanted(requested = true, recreated = true, active = false, hasLink = true))
        assertFalse(MainActivity.tileStartWanted(requested = false, recreated = false, active = false, hasLink = true))
        assertFalse(MainActivity.tileStartWanted(requested = true, recreated = false, active = true, hasLink = true))
        assertFalse(MainActivity.tileStartWanted(requested = true, recreated = false, active = false, hasLink = false))
    }

    @Test
    fun fallbackReachesMainActivityOverOtherScreens() {
        val flags = PassageTileService.OPEN_APP_FLAGS
        assertTrue(flags and Intent.FLAG_ACTIVITY_NEW_TASK != 0)
        assertTrue(flags and Intent.FLAG_ACTIVITY_CLEAR_TOP != 0)
        assertTrue(flags and Intent.FLAG_ACTIVITY_SINGLE_TOP != 0)
    }
}
