package org.bulwark.app

import org.json.JSONObject
import java.net.URL
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.X509TrustManager

/**
 * Live view when the phone is on Bulwark's own network: fetches /api/mobile/snapshot directly.
 * Bulwark's certificate is self-signed, so instead of trusting any CA we accept exactly the
 * certificate whose fingerprint was in the QR code (pinning). Anything else is refused.
 */
object LiveClient {
    fun fetch(p: Pairing): JSONObject? {
        val pin = p.pin ?: return null
        if (p.localUrl.isEmpty() || p.token.isEmpty()) return null
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf(PinnedTrust(pin)), SecureRandom())
        val c = URL("${p.localUrl.trimEnd('/')}/api/mobile/snapshot").openConnection() as HttpsURLConnection
        c.sslSocketFactory = ctx.socketFactory
        c.hostnameVerifier = javax.net.ssl.HostnameVerifier { _, _ -> true }   // identity is the pin, checked above
        c.connectTimeout = 2_500
        c.readTimeout = 5_000
        c.setRequestProperty("Authorization", "Bearer ${p.token}")
        return try {
            if (c.responseCode != 200) null
            else JSONObject(c.inputStream.bufferedReader().readText())
        } catch (e: Exception) {
            null                    // not home, Bulwark unreachable, or certificate mismatch
        } finally {
            c.disconnect()
        }
    }

    private class PinnedTrust(private val pin: String) : X509TrustManager {
        override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String?) {
            if (chain.isEmpty() || Crypto.sha256Hex(chain[0].encoded) != pin)
                throw SSLException("certificate does not match the paired Bulwark")
        }
        override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String?) =
            throw SSLException("not a server")
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }
}
