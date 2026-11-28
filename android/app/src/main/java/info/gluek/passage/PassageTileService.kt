package info.gluek.passage

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

/** Quick Settings tile that turns the proxy on and off. */
class PassageTileService : TileService() {
    override fun attachBaseContext(newBase: Context) = super.attachBaseContext(AppLanguage.wrap(newBase))

    companion object {
        /** Asks the system to redraw the tile; called by the service on every state change. */
        fun refresh(context: Context) {
            try {
                requestListeningState(context, ComponentName(context, PassageTileService::class.java))
            } catch (_: Exception) {
            }
        }

        /** Reaches MainActivity even when another Passage screen is on top of the task. */
        const val OPEN_APP_FLAGS = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP

        /** Without a link or routes there is nothing to start, so the tile is unavailable while off. */
        fun state(active: Boolean, hasLink: Boolean): Int = when {
            active -> Tile.STATE_ACTIVE
            !hasLink -> Tile.STATE_UNAVAILABLE
            else -> Tile.STATE_INACTIVE
        }

        /** The subtitle: the notification's title while on, else the off or set-up title. */
        fun subtitle(active: Boolean, hasLink: Boolean, onTitle: String?, off: String, setup: String): String = when {
            active -> onTitle ?: off
            !hasLink -> setup
            else -> off
        }
    }

    override fun onStartListening() = render()

    override fun onClick() {
        if (PassageService.active) {
            PassageService.stop(this)
            return
        }
        try {
            PassageService.start(this, "tile")
        } catch (e: Exception) {
            // The system refused a foreground start from the tile: open the app, which starts the proxy.
            Diagnostics.error("start from tile refused", e)
            openApp()
        }
    }

    private fun render() {
        val tile = qsTile ?: return
        val settings = Settings(this)
        val active = PassageService.active
        val hasLink = settings.hasLink
        val c = AppLanguage.localizedContext(this)
        tile.state = state(active, hasLink)
        tile.label = c.getString(R.string.app_name)
        tile.icon = Icon.createWithResource(this, R.drawable.ic_notification)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = subtitle(active, hasLink, PassageService.statusTitle, c.getString(R.string.home_off_title), c.getString(R.string.home_setup_title))
        }
        tile.updateTile()
    }

    @SuppressLint("StartActivityAndCollapseDeprecated")
    private fun openApp() {
        val intent = Intent(this, MainActivity::class.java)
            .addFlags(OPEN_APP_FLAGS).putExtra(MainActivity.EXTRA_START_PROXY, true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 4, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE))
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }
}
