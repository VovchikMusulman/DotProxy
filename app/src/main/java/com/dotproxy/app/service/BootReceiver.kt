package com.dotproxy.app.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import com.dotproxy.app.DotProxyApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * Automatically starts DotProxy on phone or Android TV boot (once VPN permission was granted).
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED &&
            action != Intent.ACTION_LOCKED_BOOT_COMPLETED &&
            action != Intent.ACTION_MY_PACKAGE_REPLACED
        ) {
            return
        }

        val pending = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val repo = (context.applicationContext as DotProxyApp).repository
                val settings = repo.getSettings()
                if (settings.autoStartOnBoot && VpnService.prepare(context) == null) {
                    DotProxyVpnService.start(context)
                }
            } finally {
                pending.finish()
            }
        }
    }
}
