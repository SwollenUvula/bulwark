package org.bulwark.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.util.Log
import org.json.JSONObject
import java.io.BufferedReader
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder

/**
 * Holds one long-lived HTTPS stream to the relay (ntfy) topic, so alerts arrive within seconds
 * without port forwarding, a VPN or Google services. Everything received is decrypted on the phone.
 */
class RelayService : Service() {
    @Volatile private var running = false
    private var worker: Thread? = null
    @Volatile private var conn: HttpURLConnection? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        channels(this)
        val n = Notification.Builder(this, CH_SERVICE)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("Watching your firewall")
            .setContentText("Alerts from Bulwark will appear here.")
            .setContentIntent(openApp(this))
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= 34) startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(1, n)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (Store.get(this).pairing == null) { stopSelf(); return START_NOT_STICKY }
        if (intent?.action == ACTION_RECONNECT) conn?.disconnect()   // re-pair or pull-to-refresh
        if (!running) {
            running = true
            worker = Thread(::loop, "relay").apply { isDaemon = true; start() }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        running = false
        conn?.disconnect()
        worker?.interrupt()
        super.onDestroy()
    }

    private fun loop() {
        val store = Store.get(this)
        var backoff = 2_000L
        while (running) {
            val p = store.pairing ?: break
            try {
                stream(p, store) { backoff = 2_000L }
            } catch (e: InterruptedException) {
                break
            } catch (e: Exception) {
                Log.w(TAG, "relay: ${e.message}")
            }
            if (!running) break
            store.relayState = "Reconnecting to relay…"
            try { Thread.sleep(backoff) } catch (e: InterruptedException) { break }
            backoff = (backoff * 2).coerceAtMost(5 * 60_000L)
        }
    }

    private fun stream(p: Pairing, store: Store, onOpen: () -> Unit) {
        val since = store.lastMessageId ?: "12h"     // relay keeps messages ~12 h
        val url = URL("${p.relay}/${p.topic}/json?since=${URLEncoder.encode(since, "UTF-8")}")
        val c = url.openConnection() as HttpURLConnection
        conn = c
        c.connectTimeout = 15_000
        c.readTimeout = 120_000                      // relay sends keepalives every ~45 s
        c.setRequestProperty("User-Agent", "bulwark-phone")
        try {
            if (c.responseCode != 200) throw RuntimeException("relay HTTP ${c.responseCode}")
            store.relayState = "Connected"
            onOpen()
            c.inputStream.bufferedReader().use { r: BufferedReader ->
                while (running) {
                    val line = r.readLine() ?: break
                    if (line.isBlank()) continue
                    val ev = JSONObject(line)
                    if (ev.optString("event") != "message") continue
                    handle(p, store, ev)
                }
            }
        } finally {
            c.disconnect()
            conn = null
        }
    }

    private fun handle(p: Pairing, store: Store, ev: JSONObject) {
        val msg = try {
            Crypto.open(p.key, p.topic, ev.optString("message"))
        } catch (e: Exception) {
            Log.w(TAG, "ignored a message that did not decrypt: $e")     // not from our Bulwark
            store.lastMessageId = ev.optString("id")
            return
        }
        when (msg.optString("t")) {
            "snap" -> store.offerSnapshot(msg)
            "alert" -> {
                val items = msg.optJSONArray("items") ?: return
                val list = (0 until items.length()).map { items.getJSONObject(it) }
                store.addAlerts(list)
                // don't buzz for old news replayed after the phone was off for hours
                val ts = msg.optLong("ts")
                if (System.currentTimeMillis() / 1000 - ts < 15 * 60 && ts >= store.pairedAt) notifyAlerts(list, msg.optInt("more"))
            }
        }
        store.lastMessageId = ev.optString("id")
    }

    private fun notifyAlerts(all: List<JSONObject>, more: Int) {
        val nm = getSystemService(NotificationManager::class.java)
        val rank = mapOf("warning" to 0, "action" to 1)
        val items = all.sortedBy { rank[it.optString("level")] ?: 2 }      // the important one leads
        val urgent = items.any { it.optString("level") != "info" }
        val ch = if (urgent) CH_URGENT else CH_INFO
        if (items.size == 1 && more == 0) {
            val a = items[0]
            nm.notify(nextId(), build(ch, a.optString("title"), a.optString("body")))
        } else {
            val n = items.size + more
            val title = if (items[0].optString("level") != "info") "${items[0].optString("title")} + ${n - 1} more" else "$n Bulwark alerts"
            val style = Notification.InboxStyle().setBigContentTitle(title)
            items.take(6).forEach { style.addLine(it.optString("title")) }
            if (more > 0) style.setSummaryText("+$more more")
            nm.notify(nextId(), Notification.Builder(this, ch).setSmallIcon(R.drawable.ic_shield)
                .setContentTitle(title).setContentText(items.first().optString(if (urgent) "body" else "title"))
                .setStyle(style).setAutoCancel(true).setContentIntent(openApp(this)).build())
        }
    }

    private fun build(ch: String, title: String, body: String) =
        Notification.Builder(this, ch).setSmallIcon(R.drawable.ic_shield).setContentTitle(title)
            .setContentText(body).setStyle(Notification.BigTextStyle().bigText(body))
            .setAutoCancel(true).setContentIntent(openApp(this)).build()

    private var nid = 100
    private fun nextId() = nid++.also { if (nid > 10_000) nid = 100 }

    companion object {
        private const val TAG = "Bulwark"
        const val ACTION_RECONNECT = "org.bulwark.app.RECONNECT"
        const val CH_SERVICE = "service"
        const val CH_URGENT = "urgent"
        const val CH_INFO = "info"

        fun start(ctx: Context, reconnect: Boolean = false) {
            if (Store.get(ctx).pairing == null) return
            val i = Intent(ctx, RelayService::class.java)
            if (reconnect) i.action = ACTION_RECONNECT
            try { ctx.startForegroundService(i) } catch (e: Exception) { Log.w(TAG, "start: ${e.message}") }
        }

        fun stop(ctx: Context) { ctx.stopService(Intent(ctx, RelayService::class.java)) }

        fun channels(ctx: Context) {
            val nm = ctx.getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(NotificationChannel(CH_URGENT, "Security alerts", NotificationManager.IMPORTANCE_HIGH)
                .apply { description = "Attacks, compromised devices and approvals Bulwark needs from you" })
            nm.createNotificationChannel(NotificationChannel(CH_INFO, "Automatic blocks", NotificationManager.IMPORTANCE_DEFAULT)
                .apply { description = "Addresses Bulwark blocked by itself" })
            nm.createNotificationChannel(NotificationChannel(CH_SERVICE, "Background connection", NotificationManager.IMPORTANCE_MIN)
                .apply { description = "Required by Android to receive alerts in the background. You can hide it." })
        }

        fun openApp(ctx: Context): PendingIntent = PendingIntent.getActivity(ctx, 0,
            Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }
}
