package info.gluek.passage

import android.app.Activity
import android.content.Intent
import android.os.Bundle

/**
 * The tile's fallback when the system refused its own start: starts the proxy,
 * then shows the main screen. Not exported, so only this app can reach it.
 */
class TileStartActivity : Activity() {
    companion object {
        fun startWanted(active: Boolean, hasLink: Boolean) = !active && hasLink
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // A re-created activity must not start again.
        if (savedInstanceState == null && startWanted(PassageService.active, Settings(this).hasLink)) {
            PassageService.start(this, "tile")
        }
        startActivity(Intent(this, MainActivity::class.java).addFlags(PassageTileService.OPEN_APP_FLAGS))
        finish()
    }
}
