package info.gluek.passage

import android.annotation.SuppressLint
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.text.Editable
import android.text.InputType
import android.text.TextUtils
import android.text.TextWatcher
import android.text.method.LinkMovementMethod
import android.view.Gravity
import android.view.MenuItem
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.ImageButton
import android.widget.LinearLayout
import org.json.JSONArray
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.security.MessageDigest
import java.util.concurrent.Executors

/**
 * The link (pasted or opened once, kept in app-private storage),
 * routing mode, proxy access and background running. A valid link stays
 * folded so its key is not on screen.
 */
class SettingsActivity : ThemedActivity() {
    private val worker = Executors.newSingleThreadExecutor()
    private lateinit var settings: Settings

    private lateinit var linkHeading: TextView
    private lateinit var linkInfo: TextView
    private lateinit var changeButton: Button
    private lateinit var linkBox: LinearLayout
    private lateinit var linkEdit: EditText
    private lateinit var myEdit: EditText

    private lateinit var savedRoutesSection: LinearLayout
    private lateinit var savedRoutesHeading: TextView
    private lateinit var savedRoutesList: LinearLayout
    private lateinit var editRoutesButton: Button
    private lateinit var editRoutesBar: LinearLayout
    private lateinit var routesEditHint: TextView

    private lateinit var subscriptionsSection: LinearLayout
    private var shownSubscriptionConfig = ""
    private var shareDialog: AlertDialog? = null
    private var resetDialog: AlertDialog? = null
    private var preparingShare = false
    private var subscriptionStatus = emptyList<org.json.JSONObject>()
    private var refreshingSubscriptions = false
    private var refreshResult = ""
    private var pollingSubscriptions = false
    private var subscriptionPollGeneration = 0
    private val main = android.os.Handler(android.os.Looper.getMainLooper())
    private val subscriptionPoll = object : Runnable {
        override fun run() {
            val generation = subscriptionPollGeneration
            worker.execute {
                val rows = try { Subscriptions.rows(org.json.JSONObject().put("subscriptions", Native.status().optJSONArray("subscriptions"))) }
                    catch (_: Throwable) { emptyList() }
                runOnUiThread {
                    if (isFinishing || isDestroyed || generation != subscriptionPollGeneration) return@runOnUiThread
                    subscriptionStatus = rows
                    if (editingRoutes) renderSubscriptions() else renderSavedRoutes()
                    if (shownSubscriptionConfig != settings.routesConfig) {
                        shownSubscriptionConfig = settings.routesConfig
                        describeLink()
                        showRoutes()
                    }
                    if (pollingSubscriptions) main.postDelayed(this, 2000)
                }
            }
        }
    }

    private var editingRoutes = false
    private var routeDraft: MutableList<Settings.SavedRoute>? = null

    private data class Draft(
        val link: String,
        val myRoute: String,
        val routeDraft: List<Settings.SavedRoute>? = null,
        val editingRoutes: Boolean = false,
    )
    private lateinit var batteryButton: Button
    private lateinit var backgroundState: TextView
    private lateinit var routeBox: LinearLayout
    private lateinit var aboutBox: LinearLayout
    private lateinit var scrollView: ScrollView
    private lateinit var updates: UpdateSection

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        settings = Settings(this)
        setTitle(R.string.settings)
        actionBar?.setDisplayHomeAsUpEnabled(true)
        setContentView(buildUi())
        val draft = lastNonConfigurationInstance as? Draft
        linkEdit.setText(draft?.link ?: "")
        myEdit.setText(draft?.myRoute ?: settings.myRoute)
        editingRoutes = draft?.editingRoutes ?: savedInstanceState?.getBoolean("editing_routes") ?: false
        routeDraft = draft?.routeDraft?.map { it.copy() }?.toMutableList()
        if (editingRoutes && routeDraft == null) {
            routeDraft = settings.savedRoutes.map { it.copy() }.toMutableList()
        }
        // Folded at once when a link is saved, so the key never flashes on
        // screen while describeLink checks it (a bad link unfolds).
        setLinkOpen(savedInstanceState?.getBoolean("link_open") ?: (settings.link.isEmpty() && settings.routesConfig.isEmpty()))
        renderSavedRoutes()
        showRoutes()
        describeLink()
        takeLink(intent)
    }

    // Keep unsaved fields in memory instead of the system instance-state bundle.
    @Suppress("OVERRIDE_DEPRECATION")
    override fun onRetainNonConfigurationInstance(): Any =
        Draft(linkEdit.text.toString(), myEdit.text.toString(), routeDraft?.map { it.copy() }, editingRoutes)

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putBoolean("link_open", linkBox.visibility == View.VISIBLE)
        outState.putBoolean("editing_routes", editingRoutes)
        super.onSaveInstanceState(outState)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        takeLink(intent)
    }

    override fun onResume() {
        super.onResume()
        val exempt = Ui.batteryExempt(this)
        batteryButton.visibility = if (exempt) View.GONE else View.VISIBLE
        backgroundState.visibility = if (exempt) View.VISIBLE else View.GONE
        if (updates.view.visibility == View.VISIBLE) updates.resume()
        main.removeCallbacks(subscriptionPoll)
        subscriptionPollGeneration++
        pollingSubscriptions = true
        main.post(subscriptionPoll)
    }

    override fun onPause() {
        subscriptionPollGeneration++
        pollingSubscriptions = false
        main.removeCallbacks(subscriptionPoll)
        updates.pause()
        super.onPause()
    }

    override fun onDestroy() {
        shareDialog?.dismiss()
        shareDialog = null
        resetDialog?.dismiss()
        resetDialog = null
        worker.shutdown()
        super.onDestroy()
    }

    override fun onOptionsItemSelected(item: MenuItem): Boolean {
        if (item.itemId == android.R.id.home) {
            finish()
            return true
        }
        return super.onOptionsItemSelected(item)
    }

    private fun confirmResetStrategies() {
        resetDialog?.dismiss()
        resetDialog = AlertDialog.Builder(this)
            .setTitle(R.string.reset_strategies_title)
            .setMessage(R.string.reset_strategies_body)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.reset_strategies_ok) { _, _ ->
                worker.execute {
                    val failed = try { Native.json(Native.resetStrategies()).optString("error") } catch (e: Throwable) { e.message ?: "error" }
                    runOnUiThread {
                        if (isFinishing || isDestroyed) return@runOnUiThread
                        val text = if (failed.isEmpty()) R.string.reset_strategies_done else R.string.reset_strategies_stopped
                        Toast.makeText(this, getString(text), Toast.LENGTH_SHORT).show()
                    }
                }
            }.showStyled().also { it.setOnDismissListener { _ -> if (resetDialog === it) resetDialog = null } }
    }

    /** Full-width button with room above and below it inside a card. */
    private fun spaced(button: android.widget.Button): android.widget.Button = button.apply {
        layoutParams = android.widget.LinearLayout.LayoutParams(-1, -2).apply {
            topMargin = Ui.dp(this@SettingsActivity, 12)
            bottomMargin = Ui.dp(this@SettingsActivity, 12)
        }
    }

    /** A tapped passage:// or https://passage.gluek.info/link#… link goes into the field and opens the same confirmation as Save. */
    private fun takeLink(intent: Intent?) {
        val data = intent?.takeIf { it.action == Intent.ACTION_VIEW }?.data ?: return
        if (data.scheme == "https" && data.encodedFragment.isNullOrEmpty()) return // /link without fields
        val link = data.toString()
        setIntent(Intent(this, SettingsActivity::class.java))
        linkEdit.setText(link)
        setLinkOpen(true)
        onSave()
    }

    private fun buildUi(): View {
        val col = Ui.column(this)

        val linkCard = Ui.card(this)
        col.addView(linkCard)
        linkHeading = Ui.heading(this, getString(R.string.link_label)).apply { setPadding(0, 0, 0, Ui.dp(this@SettingsActivity, 8)) }
        linkCard.addView(linkHeading)
        linkInfo = Ui.hint(this, "")
        linkCard.addView(linkInfo)
        changeButton = Ui.outlinedButton(this, getString(R.string.change_link)) { setLinkOpen(true) }
        linkCard.addView(spaced(changeButton))

        linkBox = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        linkCard.addView(linkBox)
        linkEdit = EditText(this).apply {
            id = R.id.link_edit
            isSaveEnabled = false
            hint = getString(R.string.link_hint)
            Ui.dimHint(this)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or InputType.TYPE_TEXT_VARIATION_URI
            minLines = 2
            maxLines = 4
            textSize = 13f
        }
        linkBox.addView(linkEdit)
        linkBox.addView(spaced(Ui.primaryButton(this, getString(R.string.save)) { onSave() }))

        subscriptionsSection = Ui.card(this)
        col.addView(subscriptionsSection)

        val routeCard = Ui.card(this)
        col.addView(routeCard)
        routeCard.addView(Ui.heading(this, getString(R.string.route_label)).apply { setPadding(0, 0, 0, Ui.dp(this@SettingsActivity, 8)) })
        routeBox = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        routeCard.addView(routeBox)
        routeCard.addView(Ui.hint(this, getString(R.string.route_hint)).apply {
            setPadding(0, Ui.dp(this@SettingsActivity, 6), 0, 0)
        })

        val myRouteCard = Ui.card(this)
        col.addView(myRouteCard)
        myRouteCard.addView(Ui.heading(this, getString(R.string.my_route_label)).apply { setPadding(0, 0, 0, Ui.dp(this@SettingsActivity, 8)) })
        myEdit = EditText(this).apply {
            id = R.id.my_route_edit
            isSaveEnabled = false
            setHint(R.string.my_route_hint)
            setHintTextColor(getColor(R.color.input_hint))
            setText(settings.myRoute)
            isSingleLine = true
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or InputType.TYPE_TEXT_VARIATION_URI
            textSize = 14f
        }
        val myClear = ImageButton(this).apply {
            setImageResource(android.R.drawable.ic_menu_close_clear_cancel)
            background = null
            imageTintList = android.content.res.ColorStateList.valueOf(Ui.accent(this@SettingsActivity))
            contentDescription = getString(R.string.clear)
            setOnClickListener { myEdit.text.clear(); myEdit.requestFocus() }
        }
        myClear.visibility = if (myEdit.text.isEmpty()) View.INVISIBLE else View.VISIBLE
        myEdit.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                myClear.visibility = if (s.isNullOrEmpty()) View.INVISIBLE else View.VISIBLE
            }
        })
        myRouteCard.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            addView(myEdit, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            addView(myClear)
        })
        myRouteCard.addView(spaced(Ui.primaryButton(this, getString(R.string.save)) { saveMyRoute(myEdit) }))
        myRouteCard.addView(Ui.hint(this, getString(R.string.my_route_help)))

        savedRoutesSection = Ui.card(this)
        col.addView(savedRoutesSection)

        savedRoutesHeading = Ui.heading(this, getString(R.string.saved_routes_label)).apply {
            setPadding(0, 0, 0, paddingBottom)
        }
        savedRoutesSection.addView(savedRoutesHeading)

        savedRoutesList = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
        }
        savedRoutesSection.addView(savedRoutesList)

        editRoutesButton = Ui.outlinedButton(this, getString(R.string.edit_routes)) {
            routeDraft = settings.savedRoutes.map { it.copy() }.toMutableList()
            editingRoutes = true
            renderSavedRoutes()
        }
        savedRoutesSection.addView(spaced(editRoutesButton))

        editRoutesBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            val saveBtn = Ui.primaryButton(this@SettingsActivity, getString(R.string.save)) {
                val draft = routeDraft
                if (draft != null) {
                    settings.saveRouteEdits(draft)
                    Toast.makeText(this@SettingsActivity, getString(R.string.saved), Toast.LENGTH_SHORT).show()
                    restartIfRunning()
                }
                editingRoutes = false
                routeDraft = null
                renderSavedRoutes()
                showRoutes()
                describeLink()
            }
            val cancelBtn = Ui.textButton(this@SettingsActivity, getString(android.R.string.cancel)) {
                editingRoutes = false
                routeDraft = null
                renderSavedRoutes()
            }
            addView(saveBtn, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            addView(cancelBtn, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        }
        savedRoutesSection.addView(editRoutesBar)

        routesEditHint = Ui.hint(this, getString(R.string.routes_edit_hint)).apply {
            setPadding(0, Ui.dp(this@SettingsActivity, 6), 0, 0)
        }
        savedRoutesSection.addView(routesEditHint)

        val accessCard = Ui.card(this)
        col.addView(accessCard)
        accessCard.addView(Ui.heading(this, getString(R.string.access_label)).apply { setPadding(0, 0, 0, Ui.dp(this@SettingsActivity, 8)) })
        accessCard.addView(CheckBox(this).apply {
            text = getString(R.string.auth_switch)
            isChecked = settings.auth
            setOnCheckedChangeListener { _, on ->
                settings.setAuthentication(this@SettingsActivity, on)
            }
        })
        accessCard.addView(Ui.hint(this, getString(R.string.auth_help)))
        accessCard.addView(spaced(Ui.outlinedButton(this, getString(R.string.new_access)) {
            settings.newAccess()
            restartIfRunning()
            Toast.makeText(this@SettingsActivity, getString(R.string.new_access_done), Toast.LENGTH_SHORT).show()
        }))
        accessCard.addView(Ui.hint(this, getString(R.string.new_access_help)))

        val smartCard = Ui.card(this)
        col.addView(smartCard)
        smartCard.addView(Ui.heading(this, getString(R.string.smart_label)).apply { setPadding(0, 0, 0, Ui.dp(this@SettingsActivity, 8)) })
        smartCard.addView(CheckBox(this).apply {
            text = getString(R.string.smart_switch)
            isChecked = !settings.smartOff
            setOnCheckedChangeListener { _, on -> settings.setSmart(this@SettingsActivity, on) }
        })
        smartCard.addView(Ui.hint(this, getString(R.string.smart_help)))
        smartCard.addView(spaced(Ui.outlinedButton(this, getString(R.string.reset_strategies)) { confirmResetStrategies() }))
        smartCard.addView(Ui.hint(this, getString(R.string.reset_strategies_help)))
        smartCard.addView(OwnSitesUi.controls(this, settings))

        col.addView(Ui.card(this).apply {
            addView(Ui.heading(this@SettingsActivity, getString(R.string.whatsapp)))
            addView(WhatsAppUi.controls(this@SettingsActivity, settings, false) {})
        })

        col.addView(Ui.card(this).apply {
            addView(Ui.heading(this@SettingsActivity, getString(R.string.browser_heading)))
            addView(BrowserPortUi.controls(this@SettingsActivity, settings))
        })

        val themeCard = Ui.card(this)
        col.addView(themeCard)
        themeCard.addView(Ui.heading(this, getString(R.string.theme_label)).apply { setPadding(0, 0, 0, Ui.dp(this@SettingsActivity, 8)) })
        themeCard.addView(Ui.segments(this, listOf(
            getString(R.string.theme_system), getString(R.string.theme_light), getString(R.string.theme_dark),
        ), Settings.THEMES.indexOf(settings.theme)) { index ->
            val theme = Settings.THEMES[index]
            if (settings.theme != theme) {
                settings.theme = theme
                recreate()
            }
        })

        val languageCard = Ui.card(this)
        col.addView(languageCard)
        languageCard.addView(Ui.heading(this, getString(R.string.language_label)).apply {
            setPadding(0, 0, 0, Ui.dp(this@SettingsActivity, 8))
        })
        languageCard.addView(Ui.segments(this, listOf(
            getString(R.string.language_system), getString(R.string.language_english), getString(R.string.language_russian),
        ), AppLanguage.choices.indexOf(settings.language)) { index ->
            val language = AppLanguage.choices[index]
            if (settings.language != language) {
                AppLanguage.select(this, language)
                recreate()
            }
        })

        updates = UpdateSection(this, home = false)
        updates.view.visibility = View.GONE
        val updatesCard = Ui.card(this).apply {
            visibility = View.GONE
            addView(updates.view)
        }
        col.addView(updatesCard)

        val backgroundCard = Ui.card(this)
        col.addView(backgroundCard)
        backgroundCard.addView(Ui.heading(this, getString(R.string.background_label)).apply { setPadding(0, 0, 0, Ui.dp(this@SettingsActivity, 8)) })
        backgroundCard.addView(Ui.hint(this, getString(R.string.background_help)))
        backgroundState = Ui.hint(this, getString(R.string.background_allowed)).apply {
            setPadding(0, Ui.dp(this@SettingsActivity, 8), 0, 0)
        }
        backgroundCard.addView(backgroundState)
        batteryButton = Ui.outlinedButton(this, getString(R.string.battery)) { Ui.askBatteryExemption(this) }
        backgroundCard.addView(spaced(batteryButton))
        backgroundCard.addView(CheckBox(this).apply {
            text = getString(R.string.start_on_boot)
            isChecked = settings.startOnBoot
            setOnCheckedChangeListener { _, on -> settings.startOnBoot = on }
        })
        backgroundCard.addView(Ui.hint(this, getString(R.string.start_on_boot_help)))

        val aboutCard = Ui.card(this)
        col.addView(aboutCard)
        aboutCard.addView(Ui.heading(this, getString(R.string.about_label)).apply { setPadding(0, 0, 0, Ui.dp(this@SettingsActivity, 8)) })
        aboutBox = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        aboutCard.addView(aboutBox)
        aboutCard.addView(Ui.hint(this, getString(R.string.about_cert)).apply {
            setPadding(0, Ui.dp(this@SettingsActivity, 12), 0, 0)
        })
        val certView = Ui.hint(this, certFingerprint()).apply {
            typeface = Typeface.MONOSPACE
            setTextColor(linkTextColors)
            setOnClickListener {
                Ui.copy(this@SettingsActivity, "Passage verification info",
                    "$packageName\n${certFingerprint()}", getString(R.string.about_cert_copied))
            }
        }
        aboutCard.addView(certView)
        aboutCard.addView(Ui.hint(this, getString(R.string.about_cert_help)))
        worker.execute {
            val rows = about()
            val enabled = Updater.enabled()
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                showAbout(rows)
                if (enabled) {
                    updates.view.visibility = View.VISIBLE
                    updatesCard.visibility = View.VISIBLE
                    updates.resume()
                }
            }
        }

        scrollView = Ui.scroll(this, col).apply { id = R.id.settings_scroll }
        return scrollView
    }

    private fun onSave() {
        LinkImporter.importLink(this, settings, worker, linkEdit.text.toString()) { subscribing ->
            if (subscribing) refreshSubscriptions(initial = true) else restartIfRunning()
            if (isFinishing || isDestroyed) return@importLink
            editingRoutes = false
            routeDraft = null
            renderSavedRoutes()
            linkEdit.setText("")
            describeLink(); setLinkOpen(false); showRoutes()
        }
    }

    private fun renderSubscriptions() {
        if (!::subscriptionsSection.isInitialized) return
        val rows = settings.subscriptions
        subscriptionsSection.removeAllViews()
        subscriptionsSection.addView(Ui.heading(this, getString(R.string.subscriptions)).apply { setPadding(0, 0, 0, Ui.dp(this@SettingsActivity, 8)) })
        if (rows.isEmpty()) {
            subscriptionsSection.addView(Ui.hint(this, getString(R.string.subscriptions_empty)))
            return
        }
        val checks = StaleNotices.checks(this, org.json.JSONObject().put("subscriptions", org.json.JSONArray(subscriptionStatus)))
            .associateBy { it.id }
        for (sub in rows) {
            val id = sub.getString("id")
            val status = if (Subscriptions.isClosed(sub)) sub else Subscriptions.withCheck(
                subscriptionStatus.firstOrNull { it.optString("id") == id.take(8) } ?: sub, checks[id.take(8)])
            subscriptionsSection.addView(TextView(this).apply {
                text = Subscriptions.displayName(sub.optString("name"))
                textSize = 16f
            })
            subscriptionsSection.addView(Ui.hint(this, Subscriptions.detail(this, status, all = rows)))
            if (!Subscriptions.isClosed(status) && (refreshingSubscriptions || refreshResult.isNotEmpty())) {
                subscriptionsSection.addView(Ui.hint(this, if (refreshingSubscriptions) getString(R.string.sub_refreshing) else refreshResult))
            }
            if (!Subscriptions.isClosed(status)) subscriptionsSection.addView(
                Ui.outlinedButton(this, getString(R.string.sub_share)) { shareSubscription(id, sub) }.apply {
                    isEnabled = !refreshingSubscriptions && !editingRoutes
                    layoutParams = LinearLayout.LayoutParams(-1, -2).apply { topMargin = Ui.dp(this@SettingsActivity, 12) }
                }
            )
            val buttons = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                layoutParams = LinearLayout.LayoutParams(-1, -2).apply {
                    topMargin = Ui.dp(this@SettingsActivity, 12)
                    bottomMargin = Ui.dp(this@SettingsActivity, 12)
                }
            }
            val gap = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                .apply { marginEnd = Ui.dp(this@SettingsActivity, 12) }
            if (!Subscriptions.isClosed(status)) buttons.addView(
                Ui.outlinedButton(this, getString(R.string.sub_refresh)) { refreshSubscriptions() }.apply {
                    isEnabled = !refreshingSubscriptions && !editingRoutes
                }, gap
            )
            buttons.addView(Ui.outlinedButton(this, getString(R.string.sub_remove)) {
                AlertDialog.Builder(this@SettingsActivity)
                    .setMessage(getString(R.string.sub_remove_confirm, Subscriptions.displayName(sub.optString("name"))))
                    .setNegativeButton(android.R.string.cancel, null)
                    .setPositiveButton(R.string.sub_remove) { _, _ -> removeSubscription(id) }.showStyled()
            }.apply { isEnabled = !refreshingSubscriptions && !editingRoutes }, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
            subscriptionsSection.addView(buttons)
        }
    }

    private fun refreshSubscriptions(initial: Boolean = false) {
        if (refreshingSubscriptions) return
        val previous = settings.routesConfig
        refreshingSubscriptions = true
        refreshResult = ""
        renderSubscriptions()
        worker.execute {
            var restart = false
            val message = try {
                PassageService.withSubscriptionRouter(previous) {
                    val request = Subscriptions.request(previous).put("initial", initial)
                    val result = Native.json(Native.refreshSubscriptions(request.toString().toByteArray(Charsets.UTF_8)))
                    if (result.has("error")) throw IllegalStateException()
                    val config = result.getJSONObject("config")
                    val changed = result.optBoolean("changed")
                    synchronized(Settings.configLock) {
                        if (!settings.saveSubscriptionRefresh(previous, config)) throw IllegalStateException()
                        if (!changed) PassageService.savedRefreshMetadata(previous, config.toString())
                    }
                    restart = changed
                    val errors = Subscriptions.rows(config).mapNotNull { Subscriptions.errorResource(it.optString("last_error")) }
                    if (errors.isNotEmpty()) getString(R.string.sub_failed, getString(errors.first()))
                    else getString(if (restart) R.string.sub_updated else R.string.sub_current)
                }
            } catch (_: Throwable) { getString(R.string.sub_save_failed) }
            // Restart even if the activity was closed while fetching.
            if (restart) restartIfRunning()
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                refreshingSubscriptions = false
                refreshResult = message
                subscriptionStatus = emptyList()
                renderSavedRoutes(); showRoutes(); describeLink()
            }
        }
    }

    private fun shareSubscription(id: String, sub: org.json.JSONObject) {
        if (!Subscriptions.canShare(sub)) {
            shareDialog?.dismiss()
            shareDialog = AlertDialog.Builder(this).setMessage(R.string.sub_share_relink).setPositiveButton(android.R.string.ok, null)
                .showStyled().also { it.setOnDismissListener { _ -> if (shareDialog === it) shareDialog = null } }
            return
        }
        if (preparingShare) return
        preparingShare = true
        val previous = settings.routesConfig
        worker.execute {
            val share = try {
                val request = Subscriptions.request(previous).put("id", id)
                Subscriptions.parseShare(Native.json(Native.shareSubscription(request.toString().toByteArray(Charsets.UTF_8))))
            } catch (_: Throwable) { null }
            runOnUiThread {
                preparingShare = false
                if (isFinishing || isDestroyed) return@runOnUiThread
                if (share == null) {
                    Toast.makeText(this, R.string.sub_share_failed, Toast.LENGTH_LONG).show()
                    return@runOnUiThread
                }
                showShare(share)
            }
        }
    }

    /** The invite stays in this dialog and the share intent: never in a log, report or saved state. */
    private fun showShare(share: Subscriptions.Share) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(Ui.dp(this@SettingsActivity, 24), Ui.dp(this@SettingsActivity, 8), Ui.dp(this@SettingsActivity, 24), 0)
        }
        box.addView(Ui.hint(this, getString(R.string.sub_share_warning)))
        if (share.qr.isEmpty()) {
            box.addView(Ui.hint(this, getString(R.string.sub_share_no_qr)))
        } else {
            val (size, pixels) = Subscriptions.qrPixels(share.qr, 6)
            val bitmap = android.graphics.Bitmap.createBitmap(pixels, size, size, android.graphics.Bitmap.Config.ARGB_8888)
            box.addView(android.widget.ImageView(this).apply {
                setImageBitmap(bitmap)
                contentDescription = getString(R.string.sub_share)
                adjustViewBounds = true
                scaleType = android.widget.ImageView.ScaleType.FIT_CENTER
                layoutParams = LinearLayout.LayoutParams(Ui.dp(this@SettingsActivity, 240), Ui.dp(this@SettingsActivity, 240)).apply {
                    gravity = Gravity.CENTER_HORIZONTAL
                    topMargin = Ui.dp(this@SettingsActivity, 12)
                }
            })
        }
        shareDialog?.dismiss()
        shareDialog = AlertDialog.Builder(this)
            .setTitle(R.string.sub_share)
            .setView(ScrollView(this).apply { addView(box) })
            .setNegativeButton(R.string.close, null)
            .setPositiveButton(R.string.sub_share_send) { _, _ ->
                val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, share.invite)
                try { startActivity(Intent.createChooser(send, getString(R.string.sub_share))) } catch (_: Exception) {}
            }.showStyled().also { it.setOnDismissListener { if (shareDialog === it) shareDialog = null } }
    }

    private fun removeSubscription(id: String) {
        val previous = settings.routesConfig
        worker.execute {
            val ok = try {
                val request = Subscriptions.request(previous).put("id", id)
                val result = Native.json(Native.removeSubscription(request.toString().toByteArray(Charsets.UTF_8)))
                !result.has("error") && settings.saveSubscriptionRemoval(previous, result.getJSONObject("config"))
            } catch (_: Throwable) { false }
            if (ok) restartIfRunning()
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                if (!ok) Toast.makeText(this, R.string.sub_save_failed, Toast.LENGTH_LONG).show()
                subscriptionStatus = emptyList()
                refreshResult = ""
                renderSavedRoutes(); showRoutes(); describeLink()
            }
        }
    }

    /** Saves My route in its short form (empty removes it) and restarts a running proxy. */
    private fun saveMyRoute(edit: EditText) {
        val text = edit.text.toString().trim()
        val value = if (text.isEmpty()) "" else Settings.normalizeMyRoute(text) ?: run {
            Toast.makeText(this, getString(R.string.my_route_invalid), Toast.LENGTH_LONG).show()
            return
        }
        if (edit.text.toString() != value) edit.setText(value)
        if (value == settings.myRoute) return
        settings.myRoute = value
        Toast.makeText(this, getString(if (value.isEmpty()) R.string.my_route_removed else R.string.my_route_saved), Toast.LENGTH_SHORT).show()
        showRoutes()
        restartIfRunning()
    }

    /** Start while running = restart with the saved settings. */
    private fun restartIfRunning() {
        if (PassageService.active) PassageService.start(this, "settings changed")
    }

    /** Validates the saved link and says which zone it names; a bad one unfolds the fields. */
    private fun describeLink() {
        val link = settings.link
        if (link.isEmpty() && settings.savedRoutes.isEmpty() && settings.subscriptionCount == 0) {
            linkInfo.text = getString(R.string.link_empty)
            linkInfo.visibility = View.VISIBLE
            setLinkOpen(true)
            renderSavedRoutes()
            return
        }
        worker.execute {
            var ok = false
            val text = try {
                val cfg = if (settings.routesConfig.isNotEmpty()) org.json.JSONObject(settings.routesConfig) else Native.parse(link)
                val err = cfg.optString("error")
                if (err.isNotEmpty()) getString(R.string.link_invalid, LinkImporter.errorText(this, cfg))
                else {
                    ok = true
                    val routes = cfg.optJSONArray("routes")
                    if (routes != null && routes.length() > 0) {
                        getString(R.string.import_route_count, routes.length(), settings.savedRoutes.joinToString(", ") { "${it.priority} ${it.id} (${it.type}${it.subscription.takeIf { n -> n.isNotEmpty() }?.let { n -> " · $n" }.orEmpty()})" })
                    } else if (Subscriptions.rows(cfg).isNotEmpty()) {
                        ""
                    } else {
                        val n = cfg.optJSONArray("resolvers")?.length() ?: 0
                        val extra = if (n > 0) resources.getQuantityString(R.plurals.link_extra_resolvers, n, n) else ""
                        val ipv6 = getString(if (cfg.optBoolean("tunnel_ipv6")) R.string.server_ipv6_on else R.string.server_ipv6_off)
                        getString(R.string.link_ok_zone, cfg.optString("zone")) + extra + "\n" + ipv6
                    }
                }
            } catch (e: Throwable) {
                getString(R.string.native_broken, e.message ?: e.toString())
            }
            runOnUiThread {
                linkInfo.text = text
                linkInfo.visibility = if (text.isEmpty()) View.GONE else View.VISIBLE
                if (!ok) setLinkOpen(true)
                renderSavedRoutes()
            }
        }
    }

    /** The licenses of the open-source code built into the app (res/raw/licenses.txt). */
    private fun showLicenses(title: String) {
        val text = resources.openRawResource(R.raw.licenses).bufferedReader().use { it.readText() }
        val view = TextView(this).apply {
            this.text = text
            typeface = Typeface.MONOSPACE
            textSize = 11f
            setTextIsSelectable(true)
            val pad = Ui.dp(this@SettingsActivity, 16)
            setPadding(pad, pad, pad, pad)
        }
        AlertDialog.Builder(this)
            .setTitle(title)
            .setView(ScrollView(this).apply { addView(view) })
            .setPositiveButton(android.R.string.ok, null)
            .showStyled()
    }

    /** The About block from the core, so a tester can say what they run; null without the core. */
    private fun about(): JSONArray? {
        val info = packageManager.getPackageInfo(packageName, 0)
        val code = if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else {
            @Suppress("DEPRECATION")
            info.versionCode.toLong()
        }
        return AboutInfo.load(this, info.versionName ?: "?", code)?.optJSONArray("rows")
    }

    private fun showAbout(rows: JSONArray?) {
        aboutBox.removeAllViews()
        for (i in 0 until (rows?.length() ?: 0)) {
            aboutBox.addView(Ui.hint(this, "").apply {
                text = AboutInfo.rowText(rows!!.getJSONObject(i)) { action, label -> if (action == "licenses") showLicenses(label) }
                setLinkTextColor(Ui.accent(this@SettingsActivity))
                movementMethod = LinkMovementMethod.getInstance()
            })
        }
    }

    /** SHA-256 of the signing certificate; tapping it copies the AppVerifier format. */
    private fun certFingerprint(): String = try {
        val sig = if (Build.VERSION.SDK_INT >= 28) {
            packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                .signingInfo?.apkContentsSigners?.firstOrNull()
        } else {
            // Our own package: the single signer is the one Android verified at install.
            @Suppress("DEPRECATION")
            @SuppressLint("PackageManagerGetSignatures")
            val sigs = packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNATURES).signatures
            sigs?.firstOrNull()
        }
        val d = MessageDigest.getInstance("SHA-256").digest(sig!!.toByteArray())
        d.joinToString(":") { "%02X".format(it) }
    } catch (_: Exception) {
        "?"
    }

    /** "Always tunnel" only makes sense with a link; without one the router runs auto. */
    /** The route choice for the saved link; a removed route type shows as Auto. */
    private fun showRoutes() {
        routeBox.removeAllViews()
        routeBox.addView(Ui.routeSelector(this, settings, worker::execute) { showRoutes() })
    }

    private fun renderSavedRoutes() {
        renderSubscriptions()
        val routes = if (editingRoutes) routeDraft ?: emptyList() else settings.savedRoutes
        savedRoutesSection.visibility = View.VISIBLE
        linkHeading.setPadding(0, 0, 0, linkHeading.paddingBottom)

        editRoutesButton.visibility = if (editingRoutes || routes.isEmpty()) View.GONE else View.VISIBLE
        editRoutesBar.visibility = if (editingRoutes) View.VISIBLE else View.GONE
        routesEditHint.visibility = if (editingRoutes) View.VISIBLE else View.GONE

        savedRoutesList.removeAllViews()
        if (routes.isEmpty()) {
            savedRoutesList.addView(Ui.hint(this, getString(R.string.saved_routes_empty)))
        }
        for (r in routes) {
            savedRoutesList.addView(buildRouteRow(r, editingRoutes))
        }
    }

    private fun buildRouteRow(r: Settings.SavedRoute, editing: Boolean): View {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, Ui.dp(this@SettingsActivity, 2), 0, Ui.dp(this@SettingsActivity, 2))
            alpha = if (r.on) 1f else 0.5f
        }
        if (!editing) {
            row.addView(android.widget.ImageView(this).apply {
                setImageResource(if (r.on) R.drawable.ic_check else R.drawable.ic_cross)
                setColorFilter(if (r.on) Ui.accent(this@SettingsActivity) else getColor(R.color.muted))
                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
                layoutParams = LinearLayout.LayoutParams(Ui.dp(this@SettingsActivity, 18), Ui.dp(this@SettingsActivity, 18))
                    .apply { marginEnd = Ui.dp(this@SettingsActivity, 8) }
            })
            row.addView(TextView(this).apply {
                text = "${r.priority} ${r.id} (${r.type}${r.subscription.takeIf { it.isNotEmpty() }?.let { " · $it" }.orEmpty()})"
                textSize = 14f
            })
            return row
        }

        val check = CheckBox(this).apply {
            isChecked = r.on
            setOnCheckedChangeListener { _, isChecked ->
                r.on = isChecked
                row.alpha = if (r.on) 1f else 0.5f
            }
        }
        row.addView(check)

        val label = TextView(this).apply {
            text = "${r.id} (${r.type}${r.subscription.takeIf { it.isNotEmpty() }?.let { " · $it" }.orEmpty()})"
            textSize = 14f
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
        }
        row.addView(label, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))

        lateinit var numView: TextView

        val minus = Ui.outlinedButton(this, "−") {
            r.priority = (r.priority - 5).coerceIn(0, 65535)
            numView.text = r.priority.toString()
        }.apply {
            textSize = 16f
            minWidth = 0
            minimumWidth = 0
            minHeight = Ui.dp(this@SettingsActivity, 36)
            minimumHeight = Ui.dp(this@SettingsActivity, 36)
            val padH = Ui.dp(this@SettingsActivity, 10)
            setPadding(padH, 0, padH, 0)
        }
        row.addView(minus)

        numView = TextView(this).apply {
            text = r.priority.toString()
            textSize = 14f
            gravity = Gravity.CENTER
            minWidth = Ui.dp(this@SettingsActivity, 44)
            val padH = Ui.dp(this@SettingsActivity, 4)
            setPadding(padH, 0, padH, 0)
            setOnClickListener {
                showPriorityDialog(r) {
                    numView.text = r.priority.toString()
                }
            }
        }
        row.addView(numView)

        val plus = Ui.outlinedButton(this, "+") {
            r.priority = (r.priority + 5).coerceIn(0, 65535)
            numView.text = r.priority.toString()
        }.apply {
            textSize = 16f
            minWidth = 0
            minimumWidth = 0
            minHeight = Ui.dp(this@SettingsActivity, 36)
            minimumHeight = Ui.dp(this@SettingsActivity, 36)
            val padH = Ui.dp(this@SettingsActivity, 10)
            setPadding(padH, 0, padH, 0)
        }
        row.addView(plus)

        return row
    }

    private fun showPriorityDialog(r: Settings.SavedRoute, onUpdated: () -> Unit) {
        val input = EditText(this).apply {
            inputType = InputType.TYPE_CLASS_NUMBER
            setText(r.priority.toString())
            selectAll()
            gravity = Gravity.CENTER
        }
        val pad = Ui.dp(this, 20)
        val frame = LinearLayout(this).apply {
            setPadding(pad, pad / 2, pad, 0)
            addView(input, LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT))
        }
        AlertDialog.Builder(this)
            .setTitle("${r.id} (${r.type}${r.subscription.takeIf { it.isNotEmpty() }?.let { " · $it" }.orEmpty()})")
            .setView(frame)
            .setPositiveButton(R.string.save) { _, _ ->
                val v = input.text.toString().trim().toIntOrNull()
                if (v != null) {
                    r.priority = v.coerceIn(0, 65535)
                    onUpdated()
                }
            }
            .setNegativeButton(android.R.string.cancel, null)
            .showStyled(primary = true)
    }

    private fun setLinkOpen(open: Boolean) {
        linkBox.visibility = if (open) View.VISIBLE else View.GONE
        changeButton.visibility = if (open) View.GONE else View.VISIBLE
    }

    companion object {
    }
}
