package info.gluek.passage

import org.junit.Assert.assertEquals
import org.junit.Test

class NetCoalescerTest {
    private var now = 1_000_000L
    private val c = NetCoalescer({ now })

    @Test
    fun firstCallbackWaitsOnlyTheSettleTime() {
        assertEquals(3_000L, c.delayFor("a"))
    }

    @Test
    fun lateLinkUpdatesOfTheSameNetworkWaitForTheGap() {
        c.delayFor("a")
        c.restarted()
        now += 1_500
        assertEquals(8_500L, c.delayFor("a"))
        now += 2_000
        assertEquals(6_500L, c.delayFor("a"))
    }

    @Test
    fun sameNetworkAfterTheGapSettlesNormally() {
        c.delayFor("a")
        c.restarted()
        now += 20_000
        assertEquals(3_000L, c.delayFor("a"))
    }

    @Test
    fun aDifferentNetworkIsNotHeldByTheGap() {
        c.delayFor("a")
        c.restarted()
        now += 1_000
        assertEquals(3_000L, c.delayFor("b"))
        now += 1_000
        assertEquals(8_000L, c.delayFor("b"))
    }
}
