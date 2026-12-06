package org.bulwark.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** Vector sealed by bulwark/mobile.py (key = bytes 0..31): proves phone and firewall agree. */
class CryptoTest {
    private val key = Crypto.b64url("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")
    private val topic = "bwunittesttopic12345"
    private val sealed = "AeT2IdbtVtAy2uH0P6nql+gTAYTm3FlW7V0islLGPRjuXn6wZaNUq1zEAEt6j+mdXUCz/xswuGML6nIUpsMncFA43ikdxSpjMUx7"

    @Test fun opensPythonSealedMessage() {
        val m = Crypto.open(key, topic, sealed)
        assertEquals("snap", m.getString("t"))
        assertEquals("bulwark", m.getString("host"))
        assertEquals(3, m.getInt("blocks_n"))
    }

    @Test fun rejectsWrongTopicOrKey() {
        assertThrows(Exception::class.java) { Crypto.open(key, "bwsomeothertopic1234", sealed) }
        assertThrows(Exception::class.java) { Crypto.open(ByteArray(32), topic, sealed) }
    }

    @Test fun rejectsTampering() {
        val raw = java.util.Base64.getDecoder().decode(sealed)
        raw[20] = (raw[20].toInt() xor 1).toByte()
        assertThrows(Exception::class.java) { Crypto.open(key, topic, java.util.Base64.getEncoder().encodeToString(raw)) }
    }
}
