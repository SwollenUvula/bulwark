package org.bulwark.app

import android.app.Activity
import android.content.res.Configuration
import android.graphics.Typeface
import android.os.Bundle
import android.util.TypedValue
import android.view.View
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

/** Shows Bulwark's licence and every third-party licence bundled in the app (assets/licenses.txt). */
class LicensesActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val dark = (resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES
        val bg = if (dark) 0xFF0F1115.toInt() else 0xFFF4F5F7.toInt()
        val ink = if (dark) 0xFFE8EAED.toInt() else 0xFF1B1F24.toInt()
        val muted = if (dark) 0xFF9AA0A6.toInt() else 0xFF6B7280.toInt()
        fun dp(v: Int) = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), resources.displayMetrics).toInt()

        val version = packageManager.getPackageInfo(packageName, 0).versionName
        val body = assets.open("licenses.txt").bufferedReader().use { it.readText() }

        val col = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(dp(16), dp(16), dp(16), dp(32)) }
        col.addView(TextView(this).apply {
            text = "Open-source licenses"; textSize = 22f; setTextColor(ink); typeface = Typeface.DEFAULT_BOLD
        })
        col.addView(TextView(this).apply {
            text = "Bulwark $version is free software under the MIT license. It is built with the components below, " +
                "each under its own license."
            textSize = 14f; setTextColor(muted); setPadding(0, dp(6), 0, dp(14))
        })
        // keep the original line breaks of licence texts; scroll sideways for long lines
        col.addView(HorizontalScrollView(this).apply {
            isHorizontalScrollBarEnabled = false
            addView(TextView(this@LicensesActivity).apply {
                text = body; textSize = 11f; setTextColor(ink); typeface = Typeface.MONOSPACE; setTextIsSelectable(true)
            })
        })
        setContentView(ScrollView(this).apply { setBackgroundColor(bg); fitsSystemWindows = true; addView(col) })
        window.statusBarColor = bg
        if (!dark) window.decorView.systemUiVisibility = View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
        title = "Open-source licenses"
    }
}
