package com.tapik.vpn

import org.junit.Assert.*
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger

class QuickControlGateTest {
    @Test fun staleGenerationNeverStopsReplacement() {
        val gate = QuickControlGate()
        val first = gate.begin()!!
        assertNull(gate.begin())
        assertFalse(gate.claim(null))
        assertTrue(gate.claim(first))
        assertFalse(gate.claim(first))
        val second = gate.begin()!!
        assertNotEquals(first, second)
        gate.retire(first)
        assertEquals(second, gate.current())
        assertFalse(gate.claim(first))
        assertTrue(gate.claim(second))
        assertNull(gate.current())
    }

    @Test fun lockScreenRechecksCapturedTap() {
        val gate = QuickControlGate()
        val old = gate.begin()!!
        assertEquals(QuickControlGate.Action.DISCONNECT, QuickControlGate.afterUnlock(old,old))
        gate.retire(old)
        val new = gate.begin()!!
        assertEquals(QuickControlGate.Action.IGNORE, QuickControlGate.afterUnlock(old,new))
        assertEquals(QuickControlGate.Action.IGNORE, QuickControlGate.afterUnlock(old,null))
        assertEquals(QuickControlGate.Action.OPEN_APP, QuickControlGate.afterUnlock(null,new))
        assertEquals(QuickControlGate.Action.OPEN_APP, QuickControlGate.afterUnlock(null,null))
    }

    @Test fun twoQuickDisconnectsHaveOneWinner() {
        val gate = QuickControlGate()
        val expected = gate.begin()!!
        val ready = CountDownLatch(1)
        val wins = AtomicInteger()
        val threads = (1..32).map { Thread { ready.await(); if (gate.claim(expected)) wins.incrementAndGet() }.apply { start() } }
        ready.countDown()
        threads.forEach { it.join(1000) }
        assertEquals(1,wins.get())
    }
}
