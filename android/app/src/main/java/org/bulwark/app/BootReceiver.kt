package org.bulwark.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** Reconnects to the relay after the phone restarts or the app is updated. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED || intent.action == Intent.ACTION_MY_PACKAGE_REPLACED) RelayService.start(ctx)
    }
}
