package info.gluek.passage

object HomeSetup {
    enum class DotState { OFF, ON, TRAFFIC, WARN, PROBLEM }

    fun subscriptionHintVisible(subscriptionCount: Int): Boolean = subscriptionCount == 0

    fun ringRequested(state: DotState, resumed: Boolean): Boolean = state == DotState.TRAFFIC && resumed
    data class TrafficCounters(val connections: Long, val up: Long, val down: Long)

    fun trafficChanged(previous: TrafficCounters?, current: TrafficCounters): Boolean = previous != null && previous != current

    fun trafficDeadline(previous: TrafficCounters?, current: TrafficCounters, now: Long, deadline: Long): Long =
        if (trafficChanged(previous, current)) now + 4_000 else deadline

    fun dotState(running: Boolean, startFailed: Boolean, flowing: Boolean): DotState = when {
        startFailed -> DotState.PROBLEM
        !running -> DotState.OFF
        flowing -> DotState.TRAFFIC
        else -> DotState.ON
    }

    /** The plain verdict the status card shows, from the app's facts and the core's health. */
    enum class Plain(val title: Int, private val reason: Int) {
        NOT_SET_UP(R.string.home_setup_title, R.string.home_setup_reason),
        OFF(R.string.home_off_title, R.string.home_off_reason),
        START_FAILED(R.string.home_start_failed_title, R.string.home_start_failed_reason),
        CONNECTING(R.string.home_connecting_title, R.string.home_connecting_reason),
        READY(R.string.home_ready_title, R.string.home_ready_reason),
        WORKING(R.string.home_working_title, R.string.home_working_reason),
        LIMITED(R.string.home_working_title, R.string.home_limited_reason),
        NO_INTERNET(R.string.home_no_internet_title, R.string.home_no_internet_reason),
        SERVER_DOWN(R.string.home_server_down_title, R.string.home_server_down_reason),
        NO_ROUTE(R.string.home_no_route_title, R.string.home_no_route_reason),
        SLOW(R.string.home_slow_title, R.string.home_slow_reason);

        fun reason(appSeen: Boolean): Int =
            if (this == READY && appSeen) R.string.home_working_reason else reason

        /** The line under the title: the channels while Passage works, else the reason. */
        fun detail(reasonText: String, channels: String): String = when {
            channels.isEmpty() -> reasonText
            this == WORKING -> channels
            this == LIMITED -> "$reasonText $channels"
            else -> reasonText
        }
    }

    /** The per-app route lines under the verdict, shown only while Passage works. */
    fun channelsLine(plain: Plain, channels: String): String =
        if (plain == Plain.WORKING || plain == Plain.LIMITED) channels else ""

    /** The plain reason is dropped while Passage works and the channel line says more. */
    fun reasonLine(plain: Plain, reason: String, channels: String): String =
        if (plain == Plain.WORKING && channels.isNotEmpty()) "" else reason

    /** The prefix belongs only to a running proxy with a link and no start error. */
    fun showLimited(limited: Boolean, plain: Plain): Boolean =
        limited && plain != Plain.NOT_SET_UP && plain != Plain.START_FAILED && plain != Plain.OFF

    /** Starts the second line with the network-limited prefix; the prefix stands alone when the line is empty. */
    fun withNetworkLimited(limited: Boolean, prefix: String, line: String): String = when {
        !limited -> line
        line.isEmpty() -> prefix
        else -> "$prefix · $line"
    }

    fun plain(running: Boolean, startFailed: Boolean, hasLink: Boolean, health: String, reason: String): Plain = when {
        startFailed -> Plain.START_FAILED
        !hasLink -> Plain.NOT_SET_UP
        running && health == "starting" -> Plain.CONNECTING
        running && health == "problem" -> when (reason) {
            "no_internet" -> Plain.NO_INTERNET
            "server_down" -> Plain.SERVER_DOWN
            "no_route" -> Plain.NO_ROUTE
            else -> Plain.SLOW
        }
        running && health == "limited" -> Plain.LIMITED
        running && health == "working" -> Plain.WORKING
        running -> Plain.READY
        else -> Plain.OFF
    }

    fun dotFor(plain: Plain, flowing: Boolean): DotState = when (plain) {
        Plain.START_FAILED, Plain.NO_ROUTE -> DotState.PROBLEM
        Plain.CONNECTING, Plain.NO_INTERNET, Plain.SERVER_DOWN, Plain.SLOW -> DotState.WARN
        Plain.NOT_SET_UP, Plain.OFF -> DotState.OFF
        else -> if (flowing) DotState.TRAFFIC else DotState.ON
    }

    enum class AppTab(val label: Int) {
        DELTA_CHAT(R.string.home_tab_delta),
        TELEGRAM(R.string.home_tab_telegram),
        WHATSAPP(R.string.whatsapp),
        OTHER(R.string.home_tab_other),
    }

    const val DELTA_CHAT_DOWNLOAD = "https://download.delta.chat"
    const val MOLLY_DOWNLOAD = "https://molly.im"
    const val VELTA_DOWNLOAD = "https://velta.cc/#download"
    const val TELEGRAM_X_DOWNLOAD = "https://github.com/AmanoTeam/Telegram-X-FOSS"

    data class ConnectContent(val instruction: Int?, val action: Int?, val clipboard: String?, val open: String?, val download: String?, val secondary: ConnectContent? = null)

    fun connect(tab: AppTab, socksLink: String, telegramLink: String, veltaLink: String): ConnectContent = when (tab) {
        AppTab.DELTA_CHAT -> ConnectContent(R.string.home_delta_how, R.string.copy_proxy_link, socksLink, null, DELTA_CHAT_DOWNLOAD, velta(veltaLink))
        AppTab.TELEGRAM -> ConnectContent(R.string.home_telegram_how, R.string.home_telegram_open, telegramLink, telegramLink, null,
            ConnectContent(R.string.home_telegram_calls, null, null, null, TELEGRAM_X_DOWNLOAD))
        AppTab.WHATSAPP -> ConnectContent(R.string.whatsapp_how, null, null, null, null)
        AppTab.OTHER -> ConnectContent(R.string.home_molly_other_apps, null, null, null, null)
    }

    private fun velta(link: String) = ConnectContent(R.string.home_velta_how, R.string.home_velta_open, link, link, VELTA_DOWNLOAD)

    fun isCredentialLink(link: String): Boolean = when (link.substringBefore("://")) {
        "socks5" -> '@' in link.substringAfter("://").substringBefore('/')
        "tg" -> link.substringAfter('?', "").split('&').any { it.startsWith("user=") || it.startsWith("pass=") }
        "velta" -> "/U/" in link || "/W/" in link
        else -> false
    }

    fun step(hasLink: Boolean, running: Boolean, appSeen: Boolean): Int = when {
        !hasLink -> 1
        !running -> 2
        !appSeen -> 3
        else -> 4
    }

    fun heading(hasLink: Boolean, running: Boolean, appSeen: Boolean): Int =
        if (step(hasLink, running, appSeen) == 4) R.string.home_steps_done else R.string.home_steps_pending

    fun migrateAppSeen(saved: Boolean?, hasLink: Boolean, wasRunning: Boolean): Boolean =
        saved ?: (hasLink && wasRunning)

    fun appTabColumns(fontScale: Float, availableWidth: Int, minimumLabelWidth: Int): Int =
        if (fontScale > 1.2f || minimumLabelWidth * AppTab.entries.size > availableWidth) 2 else AppTab.entries.size

    fun appTabsVisible(connected: Boolean, expanded: Boolean): Boolean = !connected || expanded

    fun appToggleLabel(connected: Boolean, expanded: Boolean): Int? = when {
        !connected -> null
        expanded -> R.string.home_hide
        else -> R.string.home_connect_another
    }

    fun password(value: String, visible: Boolean): String = if (visible) value else "••••••••"
}
