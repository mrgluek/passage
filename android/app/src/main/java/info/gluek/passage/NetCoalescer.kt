package info.gluek.passage

/**
 * Decides how long to wait after a network callback before the service
 * looks at the network. Callbacks come in bursts, and a restart is followed
 * by late link updates for the same network: those wait until the minimum
 * gap since the last restart has passed, while a different default network
 * is looked at after the short settle time only.
 */
class NetCoalescer(
    private val clock: () -> Long,
    private val settleMs: Long = 3_000L,
    private val minGapMs: Long = 10_000L,
) {
    private var lastId: String? = null
    private var lastRestart: Long? = null
    private var restartedId: String? = null

    /** Milliseconds from now until the check for this callback. */
    @Synchronized
    fun delayFor(networkId: String): Long {
        val now = clock()
        val changed = networkId != lastId
        lastId = networkId
        if (changed) return settleMs
        // Only the network that was restarted for waits out the gap.
        val earliest = if (networkId == restartedId) lastRestart?.let { it + minGapMs - now } ?: 0L else 0L
        return maxOf(settleMs, earliest)
    }

    @Synchronized
    fun restarted() {
        lastRestart = clock()
        restartedId = lastId
    }
}
