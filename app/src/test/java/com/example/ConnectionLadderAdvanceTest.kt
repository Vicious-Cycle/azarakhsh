package com.example

import com.example.core.net.ConnectionLadder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ConnectionLadderAdvanceTest {
    @Test
    fun advanceRequestIsConsumedOnce() {
        ConnectionLadder.reset()
        assertFalse(ConnectionLadder.consumeAdvanceRequest())
        ConnectionLadder.requestAdvance("test")
        assertTrue(ConnectionLadder.consumeAdvanceRequest())
        assertFalse(ConnectionLadder.consumeAdvanceRequest())
    }

    @Test
    fun resetClearsPendingRequestAndLastGoodStep() {
        ConnectionLadder.lastGoodStep = ConnectionLadder.Step.CF_ONLY
        ConnectionLadder.requestAdvance("x")
        ConnectionLadder.reset()
        assertFalse(ConnectionLadder.consumeAdvanceRequest())
        assertEquals(ConnectionLadder.Step.CONFIGURED, ConnectionLadder.lastGoodStep)
    }
}
