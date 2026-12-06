package org.bulwark.app

import android.net.Uri

/** What the QR code from the Phone tab contains. */
data class Pairing(
    val relay: String,      // https://ntfy.sh
    val topic: String,      // random, unguessable relay channel
    val key: ByteArray,     // 32-byte ChaCha20-Poly1305 key; never leaves phone or Bulwark
    val name: String,       // Bulwark's hostname
    val localUrl: String,   // https://<lan ip>[:port] for live mode on the home network
    val token: String,      // read-only bearer token for live mode
    val pin: String?,       // SHA-256 of Bulwark's TLS certificate (hex)
) {
    companion object {
        private val TOPIC = Regex("^[A-Za-z0-9_-]{16,64}$")

        fun parse(text: String): Pairing {
            val u = Uri.parse(text.trim())
            require(u.scheme == "bulwark" && u.host == "pair") { "That isn't a Bulwark pairing code." }
            require(u.getQueryParameter("v") == "1") { "This pairing code is from a newer Bulwark. Update the app." }
            fun q(k: String) = u.getQueryParameter(k) ?: throw IllegalArgumentException("Pairing code is incomplete ($k).")
            val relay = q("r").trimEnd('/')
            require(relay.startsWith("https://")) { "Relay must use https." }
            val topic = q("t")
            require(TOPIC.matches(topic)) { "Pairing code is damaged (topic)." }
            val key = try { Crypto.b64url(q("k")) } catch (e: IllegalArgumentException) { ByteArray(0) }
            require(key.size == 32) { "Pairing code is damaged (key)." }
            return Pairing(relay, topic, key, u.getQueryParameter("n") ?: "Bulwark",
                u.getQueryParameter("l") ?: "", u.getQueryParameter("a") ?: "",
                u.getQueryParameter("p")?.lowercase()?.takeIf { Regex("^[0-9a-f]{64}$").matches(it) })
        }
    }
}
