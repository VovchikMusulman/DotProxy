package com.dotproxy.app.engine

import android.content.Context
import android.content.Intent
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Controls lifecycle of the isolated ByeDPI native processes (:dpi and :dpiprobe)
 * and waits until the local SOCKS5 port is ready to accept connections.
 */
class ByeDpiController(private val context: Context) {

    suspend fun startMain(args: List<String>, port: Int = ByeDpiProcessService.DEFAULT_PORT): Boolean {
        return startService(ByeDpiProcessService::class.java, args, port)
    }

    suspend fun stopMain() {
        stopService(ByeDpiProcessService::class.java)
    }

    suspend fun startProbe(args: List<String>, port: Int = ByeDpiProcessService.PROBE_PORT): Boolean {
        return startService(ByeDpiProbeService::class.java, args, port)
    }

    suspend fun stopProbe() {
        stopService(ByeDpiProbeService::class.java)
    }

    private suspend fun startService(
        serviceClass: Class<out ByeDpiProcessService>,
        args: List<String>,
        port: Int
    ): Boolean = withContext(Dispatchers.IO) {
        stopService(serviceClass)
        delay(120)

        val intent = Intent(context, serviceClass).apply {
            action = ByeDpiProcessService.ACTION_START
            putExtra(ByeDpiProcessService.EXTRA_PORT, port)
            putExtra(ByeDpiProcessService.EXTRA_ARGS, args.toTypedArray())
        }
        context.startService(intent)

        // Wait up to 2.5s for 127.0.0.1:port to bind
        repeat(25) {
            if (isPortOpen("127.0.0.1", port)) {
                return@withContext true
            }
            delay(100)
        }
        false
    }

    private suspend fun stopService(serviceClass: Class<out ByeDpiProcessService>) = withContext(Dispatchers.IO) {
        runCatching {
            val stopIntent = Intent(context, serviceClass).apply {
                action = ByeDpiProcessService.ACTION_STOP
            }
            context.startService(stopIntent)
            context.stopService(Intent(context, serviceClass))
        }
        delay(80)
    }

    private fun isPortOpen(host: String, port: Int): Boolean {
        return runCatching {
            Socket().use { s ->
                s.connect(InetSocketAddress(host, port), 150)
                true
            }
        }.getOrDefault(false)
    }
}
