package info.gluek.passage

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.Gravity
import android.view.KeyEvent
import android.view.View
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import org.json.JSONArray
import org.json.JSONObject

/**
 * The user's own sites in Settings. The core normalises, checks and numbers
 * them (tunnel.OwnSiteRows); the list stays in the app's private settings.
 */
object OwnSitesUi {
    data class Row(val num: Int, val host: String, val name: String, val listed: Boolean, val apps: Boolean)

    /** What the core answered: the list after a change, or why it refused one. */
    data class Edit(val list: List<String>, val rows: List<Row>, val max: Int, val error: String, val coveredBy: String)

    fun request(config: String, own: List<String>, add: String? = null, remove: String = ""): JSONObject = JSONObject()
        .put("config", config).put("own", JSONArray(own)).put("remove", remove)
        .apply { if (add != null) put("add", add) }

    fun parse(out: JSONObject): Edit {
        val list = out.optJSONArray("own") ?: JSONArray()
        val rows = out.optJSONArray("rows") ?: JSONArray()
        return Edit(
            (0 until list.length()).map { list.getString(it) },
            (0 until rows.length()).map {
                val r = rows.getJSONObject(it)
                Row(r.getInt("num"), r.getString("host"), r.getString("name"), r.optBoolean("listed"), r.optBoolean("apps"))
            },
            out.optInt("max"), out.optString("error_code"), out.optString("covered_by"))
    }

    /** The last result per site number in the router's status; null without a running router. */
    fun results(status: JSONObject?): Map<Int, String>? {
        if (status == null || !status.optBoolean("running")) return null
        val list = status.optJSONArray("own_sites") ?: return emptyMap()
        return (0 until list.length()).associate {
            val s = list.getJSONObject(it)
            s.getInt("num") to s.optString("last")
        }
    }

    /** The line under a site; null while nothing can be said. */
    fun note(row: Row, results: Map<Int, String>?): Int? = when {
        row.listed -> R.string.own_site_listed
        row.apps -> R.string.own_site_apps
        results == null -> null
        else -> when (results[row.num]) {
            "smart" -> R.string.own_site_smart
            "direct" -> R.string.own_site_direct
            "stalled" -> R.string.own_site_stalled
            "failed" -> R.string.own_site_failed
            else -> R.string.own_site_new
        }
    }

    fun errorText(c: Context, edit: Edit): String = when (edit.error) {
        "" -> ""
        "empty" -> c.getString(R.string.own_site_err_empty)
        "spaces" -> c.getString(R.string.own_site_err_spaces)
        "ip" -> c.getString(R.string.own_site_err_ip)
        "zone" -> c.getString(R.string.own_site_err_zone)
        "local" -> c.getString(R.string.own_site_err_local)
        "duplicate" -> c.getString(R.string.own_site_err_duplicate)
        "covered" -> c.getString(R.string.own_site_err_covered, edit.coveredBy)
        "limit" -> c.getString(R.string.own_site_err_limit, edit.max)
        else -> c.getString(R.string.own_site_err_invalid)
    }

    private fun call(request: JSONObject): Edit =
        parse(Native.json(Native.ownSites(request.toString().toByteArray(Charsets.UTF_8))))

    private const val POLL_MS = 2000L
    /** A longer list folds, so the settings below it stay within reach. */
    private const val FOLD = 8

    /** A column that says when its window comes into view or leaves it. */
    private class Column(context: Context) : LinearLayout(context) {
        var onShown: (Boolean) -> Unit = {}
        override fun onWindowVisibilityChanged(visibility: Int) {
            super.onWindowVisibilityChanged(visibility)
            onShown(visibility == View.VISIBLE)
        }
    }

    fun controls(context: Context, settings: Settings): LinearLayout = Column(context).apply {
        orientation = LinearLayout.VERTICAL
        val gap = Ui.dp(context, 12)
        val handler = Handler(Looper.getMainLooper())
        var visible = false
        var open = false
        var results: Map<Int, String>? = null
        // The rows are asked from the core only when the list or the routes
        // change, and their views rebuilt only when the rows do.
        var loaded: Pair<String, List<String>>? = null
        var edit = Edit(emptyList(), emptyList(), 0, "", "")
        var built: List<Row>? = null
        val notes = mutableListOf<TextView>()
        val list = LinearLayout(context).apply { orientation = LinearLayout.VERTICAL }
        val count = Ui.hint(context, "").apply { gravity = Gravity.CENTER_HORIZONTAL }
        val error = Ui.hint(context, "").apply {
            setTextColor(context.getColor(R.color.warn))
            visibility = View.GONE
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        fun showError(text: String) {
            error.text = text
            error.visibility = if (text.isEmpty()) View.GONE else View.VISIBLE
        }
        fun divider() = View(context).apply { setBackgroundColor(context.getColor(R.color.card_border)) }
        lateinit var render: () -> Unit
        fun row(site: Row) = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, Ui.dp(context, 8), 0, Ui.dp(context, 8))
            addView(LinearLayout(context).apply {
                orientation = LinearLayout.VERTICAL
                addView(Ui.body(context, site.name).apply { setTextColor(context.getColor(R.color.text)) })
                addView(Ui.hint(context, "").also { notes.add(it) })
            }, LinearLayout.LayoutParams(0, -2, 1f))
            addView(Ui.textButton(context, context.getString(R.string.own_sites_remove)) {
                showError("")
                settings.setOwnSites(context, call(request("", settings.ownSites, remove = site.host)).list)
                results = null
                render()
            }.apply { contentDescription = context.getString(R.string.own_sites_remove_one, site.name) },
                LinearLayout.LayoutParams(-2, -2).apply { marginStart = gap })
        }
        val toggle = Ui.outlinedButton(context, "") {}
        render = {
            val key = settings.routesConfig to settings.ownSites
            if (key != loaded) {
                loaded = key
                edit = call(request(key.first, key.second))
                count.text = context.getString(R.string.own_sites_count, edit.rows.size, edit.max)
            }
            val folds = edit.rows.size > FOLD
            toggle.visibility = if (folds) View.VISIBLE else View.GONE
            toggle.text = if (open) context.getString(R.string.own_sites_hide)
                else context.getString(R.string.own_sites_show, edit.rows.size)
            val shown = if (folds && !open) emptyList() else edit.rows
            list.visibility = if (folds && !open) View.GONE else View.VISIBLE
            if (shown != built || edit.rows.isEmpty() && list.childCount == 0) {
                built = shown
                notes.clear()
                list.removeAllViews()
                for (site in shown) {
                    list.addView(row(site))
                    list.addView(divider(), LinearLayout.LayoutParams(-1, Ui.dp(context, 1)))
                }
                if (edit.rows.isEmpty()) list.addView(Ui.hint(context, context.getString(R.string.own_sites_empty)))
            }
            shown.forEachIndexed { i, site ->
                val text = note(site, results)?.let { context.getString(it) }.orEmpty()
                if (notes[i].text.toString() != text) notes[i].text = text
                notes[i].visibility = if (text.isEmpty()) View.GONE else View.VISIBLE
            }
        }
        val input = EditText(context).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            imeOptions = EditorInfo.IME_ACTION_DONE
            hint = "example.org"
            textSize = 16f
            Ui.dimHint(this)
        }
        fun add() {
            val added = call(request(settings.routesConfig, settings.ownSites, add = input.text.toString()))
            showError(errorText(context, added))
            if (added.error.isNotEmpty()) return
            settings.setOwnSites(context, added.list)
            input.text.clear()
            results = null
            render()
            // A folded list does not show the new row.
            added.rows.lastOrNull()?.let {
                Toast.makeText(context, context.getString(R.string.own_site_added, it.name), Toast.LENGTH_SHORT).show()
            }
        }
        // The keyboard's Done, or Enter on a hardware keyboard: a key event
        // arrives on press and again on release, so only the press adds.
        input.setOnEditorActionListener { _, action, event ->
            val handled = action == EditorInfo.IME_ACTION_DONE || event?.keyCode == KeyEvent.KEYCODE_ENTER
            if (handled && (event == null || event.action == KeyEvent.ACTION_DOWN)) add()
            handled
        }
        input.addTextChangedListener(object : android.text.TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) { showError("") }
            override fun afterTextChanged(s: android.text.Editable?) {}
        })

        addView(divider(), LinearLayout.LayoutParams(-1, Ui.dp(context, 1)).apply { topMargin = gap })
        addView(Ui.cardHeading(context, context.getString(R.string.own_sites_title)).apply {
            textSize = 16f
            setPadding(0, gap, 0, Ui.dp(context, 8))
        })
        addView(Ui.hint(context, context.getString(R.string.own_sites_help)))
        addView(input, LinearLayout.LayoutParams(-1, -2).apply { topMargin = gap })
        addView(error)
        addView(Ui.outlinedButton(context, context.getString(R.string.own_sites_add)) { add() },
            LinearLayout.LayoutParams(-1, -2).apply { topMargin = gap; bottomMargin = gap })
        addView(count)
        addView(toggle, LinearLayout.LayoutParams(-1, -2).apply { topMargin = gap })
        addView(list, LinearLayout.LayoutParams(-1, -2).apply { topMargin = gap })

        // How the sites went comes from the running router, asked only while
        // the screen is in view and rows are shown; status may wait for a
        // restart, so it is read off the UI thread.
        lateinit var poll: Runnable
        fun next() {
            handler.removeCallbacks(poll)
            handler.postDelayed(poll, POLL_MS)
        }
        poll = Runnable {
            if (built.isNullOrEmpty()) {
                render()
                next()
                return@Runnable
            }
            Thread {
                val got = if (PassageService.active) try {
                    results(Native.json(Native.status(0)))
                } catch (_: Throwable) { null } else null
                handler.post {
                    if (!visible) return@post
                    results = got
                    render()
                    next()
                }
            }.start()
        }
        onShown = { now ->
            visible = now
            handler.removeCallbacks(poll)
            if (now) handler.post(poll)
        }
        // Opening the list shows how the sites went at once.
        toggle.setOnClickListener {
            open = !open
            render()
            handler.removeCallbacks(poll)
            handler.post(poll)
        }
        render()
    }
}
