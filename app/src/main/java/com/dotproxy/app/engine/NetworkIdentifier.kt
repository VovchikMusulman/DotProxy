package com.dotproxy.app.engine

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.telephony.TelephonyManager

/**
 * Produces a stable identifier for the current network (Wi-Fi vs Mobile carrier)
 * so DotProxy caches the best working DPI profile per ISP/network.
 */
object NetworkIdentifier {

    fun getCurrentNetworkKey(context: Context): String {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return "unknown"
        val network = cm.activeNetwork ?: return "offline"
        val caps = cm.getNetworkCapabilities(network) ?: return "unknown"

        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> {
                val wm = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
                val ssid = runCatching { wm?.connectionInfo?.ssid?.trim('"') }.getOrNull()
                if (!ssid.isNullOrBlank() && ssid != "<unknown ssid>") {
                    "wifi:$ssid"
                } else {
                    "wifi:default"
                }
            }
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> {
                val tm = context.getSystemService(Context.TELEPHONY_SERVICE) as? TelephonyManager
                val op = runCatching { tm?.networkOperator?.ifBlank { null } }.getOrNull() ?: "cellular"
                "mobile:$op"
            }
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet:lan"
            else -> "other"
        }
    }

    fun isOnline(context: Context): Boolean {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return false
        val network = cm.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(network) ?: return false
        return caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
    }
}
