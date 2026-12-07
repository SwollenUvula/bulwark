package org.bulwark.app

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.provider.Settings
import android.text.InputType
import android.text.TextUtils
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.Button
import android.widget.EditText
import android.widget.GridLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.PopupMenu
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import com.google.zxing.integration.android.IntentIntegrator
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.Executors

/** One screen: pair with the QR code, then the dashboard. Built in code to keep the app tiny. */
class MainActivity : Activity() {
    private lateinit var store: Store
    private lateinit var root: LinearLayout
    private val main = Handler(Looper.getMainLooper())
    private val io = Executors.newSingleThreadExecutor()

    // live mode (phone on Bulwark's own network)
    @Volatile private var live: JSONObject? = null
    @Volatile private var liveAt = 0L
    private var liveFails = 0
    private var resumed = false
    private val listener: () -> Unit = { render() }

    private val dark get() = (resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES
    private val cBg get() = if (dark) 0xFF0F1115.toInt() else 0xFFF4F5F7.toInt()
    private val cCard get() = if (dark) 0xFF1A1D23.toInt() else 0xFFFFFFFF.toInt()
    private val cText get() = if (dark) 0xFFE8EAED.toInt() else 0xFF1B1F24.toInt()
    private val cMuted get() = if (dark) 0xFF9AA0A6.toInt() else 0xFF6B7280.toInt()
    private val cBrand = 0xFF2F5BD3.toInt()
    private val cGood = 0xFF1E9E5A.toInt()
    private val cWarn = 0xFFD98A00.toInt()
    private val cBad = 0xFFD33F3F.toInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        store = Store.get(this)
        RelayService.channels(this)
        root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(16), dp(12), dp(16), dp(24)) }
        val scroll = ScrollView(this).apply { setBackgroundColor(cBg); addView(root); fitsSystemWindows = true }
        setContentView(scroll)
        window.statusBarColor = cBg
        if (!dark) window.decorView.systemUiVisibility = View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
        handleLink(intent)
        RelayService.start(this)
    }

    override fun onNewIntent(intent: Intent) { super.onNewIntent(intent); handleLink(intent) }

    override fun onResume() {
        super.onResume()
        resumed = true
        store.listen(listener)
        render()
        pollLive()
        main.postDelayed(ticker, 30_000)
    }

    override fun onPause() {
        resumed = false
        store.unlisten(listener)
        main.removeCallbacksAndMessages(null)
        super.onPause()
    }

    // Keeps "updated 3 min ago" text current.
    private val ticker = object : Runnable { override fun run() { render(); main.postDelayed(this, 30_000) } }

    private fun pollLive() {
        if (!resumed) return
        val p = store.pairing ?: return
        io.execute {
            val s = LiveClient.fetch(p)
            main.post {
                if (s != null) { live = s; liveAt = System.currentTimeMillis(); liveFails = 0 } else liveFails++
                render()
                // fast while it works; back off when we're away from home
                main.postDelayed({ pollLive() }, if (s != null) 5_000L else if (liveFails < 3) 10_000L else 30_000L)
            }
        }
    }

    // ------------------------------------------------------------ pairing
    private fun scan() {
        IntentIntegrator(this).setDesiredBarcodeFormats(IntentIntegrator.QR_CODE).setBeepEnabled(false)
            .setPrompt("Scan the QR code on Bulwark's Phone tab").setOrientationLocked(false).initiateScan()
    }

    @Deprecated("The newer result API needs AndroidX; this app has no AndroidX dependency")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        IntentIntegrator.parseActivityResult(requestCode, resultCode, data)?.contents?.let { pair(it) }
    }

    private fun handleLink(i: Intent?) {
        val d = i?.data ?: return
        if (d.scheme == "bulwark") { pair(d.toString()); i.data = null }
    }

    private fun pasteDialog() {
        val clip = (getSystemService(CLIPBOARD_SERVICE) as ClipboardManager).primaryClip
        val guess = clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString()?.takeIf { it.startsWith("bulwark://") } ?: ""
        val input = EditText(this).apply {
            hint = "bulwark://pair?..."; setText(guess)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        }
        AlertDialog.Builder(this).setTitle("Paste pairing link").setView(input)
            .setPositiveButton("Pair") { _, _ -> pair(input.text.toString()) }
            .setNegativeButton("Cancel", null).show()
    }

    private fun pair(text: String) {
        val p = try { Pairing.parse(text) } catch (e: IllegalArgumentException) {
            AlertDialog.Builder(this).setTitle("Couldn't pair").setMessage(e.message).setPositiveButton("OK", null).show()
            return
        }
        store.pairing = p
        live = null; liveAt = 0; liveFails = 0
        RelayService.start(this, reconnect = true)
        Toast.makeText(this, "Paired with ${p.name}", Toast.LENGTH_SHORT).show()
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 2)
        main.removeCallbacksAndMessages(null)
        pollLive()
        main.postDelayed(ticker, 30_000)
    }

    private fun menu(anchor: View) {
        val m = PopupMenu(this, anchor)
        m.menu.add(0, 1, 0, "Refresh")
        if (!batteryExempt()) m.menu.add(0, 2, 0, "Get alerts on time (battery setting)")
        m.menu.add(0, 3, 0, "Pair again (scan new code)")
        m.menu.add(0, 4, 0, "Unpair this phone")
        m.menu.add(0, 5, 0, "Open-source licenses")
        m.setOnMenuItemClickListener {
            when (it.itemId) {
                1 -> refresh()
                2 -> askBattery()
                3 -> scan()
                4 -> AlertDialog.Builder(this).setTitle("Unpair?")
                    .setMessage("This phone stops receiving Bulwark updates. Also press Unpair on Bulwark's Phone tab.")
                    .setPositiveButton("Unpair") { _, _ -> RelayService.stop(this); store.pairing = null; live = null; render() }
                    .setNegativeButton("Cancel", null).show()
                5 -> licenses()
            }
            true
        }
        m.show()
    }

    private fun licenses() = startActivity(Intent(this, LicensesActivity::class.java))

    private fun refresh() {
        RelayService.start(this, reconnect = true)
        main.removeCallbacksAndMessages(null)
        liveFails = 0
        pollLive()
        main.postDelayed(ticker, 30_000)
    }

    private fun batteryExempt() = getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(packageName)

    private fun askBattery() {
        try {
            startActivity(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName")))
        } catch (e: Exception) {
            startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
        }
    }

    // ------------------------------------------------------------ rendering
    private fun render() {
        root.removeAllViews()
        val p = store.pairing
        if (p == null) return renderWelcome()

        val isLive = live != null && System.currentTimeMillis() - liveAt < 20_000
        val s = if (isLive) live!! else store.snapshot

        // header
        val head = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        head.addView(ImageView(this).apply {
            setImageResource(R.drawable.ic_shield); setColorFilter(cBrand)
            layoutParams = LinearLayout.LayoutParams(dp(30), dp(30)).apply { rightMargin = dp(10) }
        })
        head.addView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f)
            addView(text(s?.optString("host")?.ifEmpty { null } ?: p.name, 22f, cText, bold = true))
            addView(freshness(s, isLive))
        })
        head.addView(Button(this).apply {
            text = "⋮"; textSize = 22f; setTextColor(cText); background = null
            layoutParams = LinearLayout.LayoutParams(dp(48), dp(48))
            setOnClickListener { menu(it) }
        })
        root.addView(head)

        if (s == null) {
            root.addView(card(text("Waiting for the first update from Bulwark…\n\n" +
                "It sends one right after pairing and then every few minutes. Make sure the box is running the latest Bulwark and that this phone has internet.", 15f, cMuted)))
            renderAlerts()
            return
        }

        // protection mode
        val mode = s.optString("mode")
        val (modeText, modeColor) = when (mode) {
            "auto" -> "Protecting automatically" to cGood
            "suggest" -> "Asking you before acting" to cBrand
            else -> "Watching only (not blocking)" to cWarn
        }
        root.addView(pill(modeText, modeColor).apply { (layoutParams as LinearLayout.LayoutParams).topMargin = dp(12) })
        s.optJSONObject("ddos")?.takeIf { it.optBoolean("attack") }?.let { d ->
            root.addView(card(text("Under attack", 17f, cBad, bold = true),
                text((if (d.optInt("pps") > 0) "The DDoS shield is dropping about %,d packets/s and has tightened its limits. ".format(d.optInt("pps"))
                    else "The flood has quietened. Limits stay tight until it has been calm for a few minutes. ") +
                    "Started ${ago(d.optLong("since"))}. Your own devices are not limited.", 14f, cText)).apply {
                background = round((cBad and 0x00FFFFFF) or 0x1F000000, 14f)
            })
        }

        // numbers
        val rate = s.optJSONObject("rate") ?: JSONObject()
        val grid = GridLayout(this).apply { columnCount = 2; useDefaultMargins = false }
        listOf(
            s.optInt("blocks_n").toString() to "Blocked now",
            s.optInt("pending_n").toString() to "Need your OK",
            s.optInt("devices").toString() to "Devices on network",
            num(rate.optDouble("new_conns", Double.NaN)) to "New connections (last check)",
            num(rate.optDouble("drops", Double.NaN)) to "Dropped packets (last check)",
            s.optInt("intel").let { if (it > 0) "%,d".format(it) else "off" } to "Known-bad addresses",
        ).forEach { (v, k) -> grid.addView(stat(v, k, highlight = k == "Need your OK" && v != "0")) }
        root.addView(grid)

        // AI analyst
        s.optJSONObject("analyst")?.takeIf { it.optBoolean("on") && it.optString("summary").isNotBlank() }?.let { a ->
            val lvl = a.optString("level")
            root.addView(card(text("AI analyst" + if (lvl.isNotEmpty()) " · $lvl" else "", 13f, cMuted, bold = true),
                text(a.optString("summary"), 15f, cText)))
        }

        // pending approvals
        val pending = s.optJSONArray("pending") ?: JSONArray()
        if (pending.length() > 0) {
            val rows = (0 until pending.length()).map { pending.getJSONArray(it) }.map { r ->
                row("${verb(r.optString(1))} ${r.optString(2)}", "${r.optString(3)} · ${pct(r.optDouble(4))} sure")
            }
            root.addView(card(text("Waiting for your approval", 13f, cMuted, bold = true), *rows.toTypedArray(),
                text("Approve or reject these in the Bulwark web dashboard.", 13f, cMuted)))
        }

        renderAlerts()

        // where attacks come from (last 24 h): [[country code, blocked attempts, blocked addresses], ...]
        val geo = s.optJSONArray("geo") ?: JSONArray()
        if (geo.length() > 0) {
            val rows = (0 until geo.length()).map { geo.getJSONArray(it) }.map { g ->
                val cc = g.optString(0)
                val name = java.util.Locale("", cc).getDisplayCountry(java.util.Locale.ENGLISH).ifEmpty { cc }
                val blocked = g.optInt(2)
                row("${flag(cc)}  $name", "%,d blocked attempts".format(g.optInt(1)) +
                    if (blocked > 0) " · $blocked address${if (blocked == 1) "" else "es"} blocked" else "")
            }
            root.addView(card(text("Where attacks come from (24 h)", 13f, cMuted, bold = true), *rows.toTypedArray(),
                text("See the world map in the web dashboard.", 13f, cMuted)))
        }

        // findings
        val findings = s.optJSONArray("findings") ?: JSONArray()
        if (findings.length() > 0) {
            val rows = (0 until minOf(findings.length(), 12)).map { findings.getJSONArray(it) }.map { f ->
                row("${kind(f.optString(1))}${if (f.optString(2).isNotEmpty()) " from " + f.optString(2) else ""}",
                    "${ago(f.optLong(0))} · ${f.optString(3)}")
            }
            root.addView(card(text("What the AI noticed", 13f, cMuted, bold = true), *rows.toTypedArray()))
        }

        // blocks
        val blocks = s.optJSONArray("blocks") ?: JSONArray()
        if (blocks.length() > 0) {
            val rows = (0 until minOf(blocks.length(), 15)).map { blocks.getJSONArray(it) }.map { b ->
                row(b.optString(0), "unblocks in ${dur(b.optLong(1))}")
            }
            val extra = s.optInt("blocks_n") - rows.size
            root.addView(card(text("Blocked addresses", 13f, cMuted, bold = true), *rows.toTypedArray(),
                *(if (extra > 0) arrayOf(text("+ $extra more", 13f, cMuted)) else emptyArray())))
        }

        if (!isLive) root.addView(text("Away from home, the dashboard updates every few minutes through the encrypted relay. " +
            "Alerts arrive right away. On Bulwark's own network it updates every few seconds.", 12f, cMuted).apply { setPadding(dp(4), dp(16), dp(4), 0) })
        if (!batteryExempt()) root.addView(Button(this).apply {
            text = "Alerts can be late while the phone sleeps. Tap to fix."
            isAllCaps = false; setTextColor(cBrand); background = null
            setOnClickListener { askBattery() }
        })
    }

    private fun renderAlerts() {
        val alerts = store.alerts()
        if (alerts.isEmpty()) return
        val rows = alerts.take(8).map { a ->
            val c = when (a.optString("level")) { "warning" -> cBad; "action" -> cWarn; else -> cText }
            row(a.optString("title"), "${ago(a.optLong("ts"))} · ${a.optString("body")}", c)
        }
        root.addView(card(text("Recent alerts", 13f, cMuted, bold = true), *rows.toTypedArray()))
    }

    private fun renderWelcome() {
        root.gravity = Gravity.CENTER_HORIZONTAL
        root.addView(ImageView(this).apply {
            setImageResource(R.drawable.ic_shield); setColorFilter(cBrand)
            layoutParams = LinearLayout.LayoutParams(dp(72), dp(72)).apply { topMargin = dp(48); gravity = Gravity.CENTER_HORIZONTAL }
        })
        root.addView(text("Bulwark", 28f, cText, bold = true).apply { gravity = Gravity.CENTER })
        root.addView(text("See your firewall from anywhere, with no port forwarding or VPN.", 16f, cMuted).apply {
            gravity = Gravity.CENTER; setPadding(dp(8), dp(8), dp(8), dp(24))
        })
        root.addView(card(
            text("1.  On a computer, open Bulwark's web dashboard and go to the Phone tab.", 15f, cText),
            text("2.  Press \"Pair my phone\".", 15f, cText),
            text("3.  Scan the QR code it shows.", 15f, cText)))
        root.addView(Button(this).apply {
            text = "Scan QR code"; isAllCaps = false; textSize = 17f; setTextColor(0xFFFFFFFF.toInt())
            background = round(cBrand, 12f)
            layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, dp(52)).apply { topMargin = dp(20) }
            setOnClickListener { scan() }
        })
        root.addView(Button(this).apply {
            text = "Paste pairing link instead"; isAllCaps = false; setTextColor(cBrand); background = null
            layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, dp(48)).apply { topMargin = dp(4) }
            setOnClickListener { pasteDialog() }
        })
        root.addView(text("Everything Bulwark sends is encrypted with a key that only your firewall and this phone have.", 12f, cMuted).apply {
            gravity = Gravity.CENTER; setPadding(dp(8), dp(24), dp(8), 0)
        })
        root.addView(Button(this).apply {
            text = "Open-source licenses"; isAllCaps = false; textSize = 12f; setTextColor(cMuted); background = null
            layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, dp(40)).apply { topMargin = dp(8) }
            setOnClickListener { licenses() }
        })
    }

    private fun freshness(s: JSONObject?, isLive: Boolean): View {
        val (t, c) = when {
            isLive -> "● Live, on your home network" to cGood
            s == null -> store.relayState to cMuted
            else -> {
                val age = System.currentTimeMillis() / 1000 - s.optLong("ts")
                val relayDown = store.relayState != "Connected"
                when {
                    age > 3600 -> "Last update ${ago(s.optLong("ts"))}. Is Bulwark online?" to cBad
                    relayDown -> "Updated ${ago(s.optLong("ts"))} · ${store.relayState}" to cWarn
                    else -> "Updated ${ago(s.optLong("ts"))} via encrypted relay" to cMuted
                }
            }
        }
        return text(t, 13f, c)
    }

    // ------------------------------------------------------------ little view helpers
    private fun dp(v: Int) = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), resources.displayMetrics).toInt()

    private fun round(color: Int, r: Float) = GradientDrawable().apply { setColor(color); cornerRadius = dp(1) * r }

    private fun text(s: String, size: Float, color: Int, bold: Boolean = false) = TextView(this).apply {
        text = s; textSize = size; setTextColor(color)
        if (bold) typeface = Typeface.DEFAULT_BOLD
        setLineSpacing(0f, 1.15f)
    }

    private fun card(vararg kids: View) = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = round(cCard, 14f)
        setPadding(dp(16), dp(14), dp(16), dp(14))
        layoutParams = LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = dp(12) }
        kids.forEachIndexed { i, v -> if (i > 0) (v.layoutParams as? LinearLayout.LayoutParams ?: LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT)).let { lp -> lp.topMargin = dp(8); v.layoutParams = lp }; addView(v) }
    }

    private fun row(title: String, sub: String, color: Int = cText) = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        addView(text(title, 15f, color, bold = true))
        addView(text(sub, 13f, cMuted).apply { maxLines = 3; ellipsize = TextUtils.TruncateAt.END })
    }

    private fun pill(s: String, color: Int) = text(s, 14f, color, bold = true).apply {
        background = round((color and 0x00FFFFFF) or 0x22000000, 20f)
        setPadding(dp(12), dp(6), dp(12), dp(6))
        layoutParams = LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT)
    }

    private fun stat(v: String, k: String, highlight: Boolean) = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        background = round(cCard, 14f)
        setPadding(dp(14), dp(12), dp(14), dp(12))
        addView(text(v, 26f, if (highlight) cWarn else cText, bold = true))
        addView(text(k, 12f, cMuted).apply { maxLines = 2 })
        layoutParams = GridLayout.LayoutParams(GridLayout.spec(GridLayout.UNDEFINED, 1f), GridLayout.spec(GridLayout.UNDEFINED, 1f)).apply {
            width = 0; setMargins(dp(4), dp(10), dp(4), 0)
        }
    }

    private fun num(d: Double) = if (d.isNaN()) "–" else if (d >= 100) "%,d".format(d.toLong()) else if (d == Math.floor(d)) d.toLong().toString() else "%.1f".format(d)
    private fun flag(cc: String) = if (cc.length == 2 && cc.all { it in 'A'..'Z' })
        String(Character.toChars(0x1F1E6 + (cc[0] - 'A'))) + String(Character.toChars(0x1F1E6 + (cc[1] - 'A'))) else ""
    private fun pct(c: Double) = "${(c * 100).toInt()}%"
    private fun ago(ts: Long): String {
        val s = maxOf(0, System.currentTimeMillis() / 1000 - ts)
        return when { s < 60 -> "just now"; s < 3600 -> "${s / 60} min ago"; s < 86400 -> "${s / 3600} h ago"; else -> "${s / 86400} d ago" }
    }
    private fun dur(s: Long) = when { s < 3600 -> "${maxOf(1, (s + 59) / 60)} min"; s < 86400 -> "%.1f h".format(s / 3600.0); else -> "%.1f d".format(s / 86400.0) }
    private fun verb(k: String) = when (k) { "block" -> "Block"; "ratelimit" -> "Rate-limit"; "tune" -> "Change"; else -> k }
    private fun kind(k: String) = when (k) {
        "port_scan" -> "Port scan"; "syn_flood" -> "Flood attack"; "brute_force" -> "Password guessing"
        "intel_contact" -> "Contact with known-bad address"; "traffic_anomaly" -> "Unusual traffic"
        "ml_anomaly" -> "GPU AI: unusual traffic"; "anomaly_contributor" -> "Part of unusual traffic"
        else -> k.replace('_', ' ').replaceFirstChar { it.uppercase() }
    }

}
