package org.bulwark.app

import android.content.Context
import android.os.Handler
import android.os.Looper
import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64

/** Pairing, the latest dashboard snapshot and recent alerts, shared by the screen and the service. */
class Store private constructor(ctx: Context) {
    private val prefs = ctx.getSharedPreferences("bulwark", Context.MODE_PRIVATE)

    var pairing: Pairing?
        get() {
            val topic = prefs.getString("topic", null) ?: return null
            return Pairing(prefs.getString("relay", "")!!, topic,
                Base64.getDecoder().decode(prefs.getString("key", "")), prefs.getString("name", "Bulwark")!!,
                prefs.getString("local", "")!!, prefs.getString("token", "")!!, prefs.getString("pin", null))
        }
        set(p) {
            val e = prefs.edit().clear()
            if (p != null) e.putString("relay", p.relay).putString("topic", p.topic)
                .putString("key", Base64.getEncoder().encodeToString(p.key)).putString("name", p.name)
                .putString("local", p.localUrl).putString("token", p.token).putString("pin", p.pin)
                .putLong("paired_at", System.currentTimeMillis() / 1000)
            e.apply()
            changed()
        }

    /** Newest relay snapshot (by its own timestamp). */
    var snapshot: JSONObject?
        get() = prefs.getString("snap", null)?.let { runCatching { JSONObject(it) }.getOrNull() }
        private set(v) { prefs.edit().putString("snap", v?.toString()).apply() }

    /** Alerts from before this phone was paired are shown in the list but never buzz. */
    val pairedAt: Long get() = prefs.getLong("paired_at", 0)

    var lastMessageId: String?
        get() = prefs.getString("last_id", null)
        set(v) { prefs.edit().putString("last_id", v).apply() }

    var relayState: String = "Connecting…"
        set(v) { field = v; changed() }

    fun offerSnapshot(s: JSONObject): Boolean {
        val cur = snapshot
        if (cur != null && cur.optLong("ts") >= s.optLong("ts")) return false
        snapshot = s
        changed()
        return true
    }

    fun alerts(): List<JSONObject> {
        val a = JSONArray(prefs.getString("alerts", "[]"))
        return (0 until a.length()).map { a.getJSONObject(it) }
    }

    fun addAlerts(items: List<JSONObject>) {
        val all = (items.reversed() + alerts()).take(50)
        prefs.edit().putString("alerts", JSONArray(all).toString()).apply()
        changed()
    }

    // ---- change notification to whatever is on screen (same process) ----
    private val main = Handler(Looper.getMainLooper())
    private val listeners = mutableSetOf<() -> Unit>()
    fun listen(f: () -> Unit) { listeners += f }
    fun unlisten(f: () -> Unit) { listeners -= f }
    private fun changed() { main.post { listeners.toList().forEach { it() } } }

    companion object {
        @Volatile private var inst: Store? = null
        fun get(ctx: Context): Store = inst ?: synchronized(this) { inst ?: Store(ctx.applicationContext).also { inst = it } }
    }
}
