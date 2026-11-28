package info.gluek.passage

import android.service.quicksettings.Tile
import org.junit.Assert.assertEquals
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
}
