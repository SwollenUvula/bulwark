package org.bulwark.app

import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.Base64
import java.util.zip.Inflater
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.json.JSONObject

/**
 * Opens messages sealed by bulwark/mobile.py:
 *   base64( 0x01 | nonce[12] | ChaCha20-Poly1305(zlib(json)) ), AAD = "bulwark-v1|<topic>".
 * A message that fails authentication (wrong key, wrong topic, tampered) throws.
 */
object Crypto {
    private const val VERSION: Byte = 1

    fun open(key: ByteArray, topic: String, text: String): JSONObject {
        val raw = Base64.getDecoder().decode(text.trim())
        require(raw.size > 13 + 16 && raw[0] == VERSION) { "not a Bulwark message" }
        val c = cipher()
        c.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(raw.copyOfRange(1, 13)))
        c.updateAAD("bulwark-v1|$topic".toByteArray())
        val z = c.doFinal(raw, 13, raw.size - 13)
        return JSONObject(inflate(z))
    }

    // Android (Conscrypt, API 28+) and desktop Java name the same cipher differently.
    private fun cipher(): Cipher = try {
        Cipher.getInstance("ChaCha20/Poly1305/NoPadding")
    } catch (e: java.security.GeneralSecurityException) {
        Cipher.getInstance("ChaCha20-Poly1305")
    }

    private fun inflate(z: ByteArray): String {
        val inf = Inflater()
        inf.setInput(z)
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        while (!inf.finished()) {
            val n = inf.inflate(buf)
            if (n == 0 && (inf.needsInput() || inf.needsDictionary())) break
            out.write(buf, 0, n)
            require(out.size() < 4 shl 20) { "message too large" }
        }
        inf.end()
        return out.toString(Charsets.UTF_8.name())
    }

    fun b64url(s: String): ByteArray = Base64.getUrlDecoder().decode(s.trim().trimEnd('='))

    fun sha256Hex(b: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }
}
