package info.gluek.passage

import org.junit.Assert.*
import org.junit.Test

class BrowserSwitchTest {
    // A switch whose programmatic change fires the listener, as Android's does.
    private class Fake(var enabled: Boolean = false, val failing: Boolean = false) {
        var applied = mutableListOf<Boolean>()
        var checked = false
        var noPort = 0
        lateinit var logic: BrowserSwitchLogic
        init {
            logic = BrowserSwitchLogic(
                apply = { applied += it; if (it && failing) throw IllegalStateException("no port") else enabled = it },
                enabled = { enabled },
                setChecked = { set(it) },
                onNoPort = { noPort++ })
        }
        fun set(value: Boolean) { if (checked != value) { checked = value; logic.changed(value, true) } }
    }

    @Test fun noFreePortRevertsWithoutApplyingOffAgain() {
        val f = Fake(failing = true)
        f.set(true)
        assertEquals(listOf(true), f.applied) // no second call with false: no service restart
        assertFalse(f.checked)
        assertEquals(1, f.noPort)
    }

    @Test fun userChangesStillApply() {
        val f = Fake()
        f.set(true)
        f.set(false)
        assertEquals(listOf(true, false), f.applied)
    }

    @Test fun notListeningIsHiddenWhileTheServiceRestarts() {
        val f = Fake(enabled = true)
        assertTrue(f.logic.mayShowNotListening())
        f.logic.changed(true, true)
        assertFalse(f.logic.mayShowNotListening())
        f.logic.restartDone()
        assertTrue(f.logic.mayShowNotListening())
    }

    @Test fun nothingIsShownAfterTheSwitchWentOff() {
        val f = Fake()
        f.set(true)
        f.logic.restartDone()
        assertTrue(f.logic.mayShowNotListening())
        f.set(false) // a status reply that arrives now must not post "not listening"
        assertFalse(f.logic.mayShowNotListening())
        assertFalse(f.logic.mayShowStatus())
    }

    @Test fun noRestartPendingWhenTheServiceIsStopped() {
        val f = Fake()
        f.logic.changed(true, false)
        assertTrue(f.logic.mayShowNotListening())
    }
}
