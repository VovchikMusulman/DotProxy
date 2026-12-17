package com.dotproxy.app.engine

import android.app.Service
import android.content.Intent
import android.os.IBinder
import android.os.Process
import android.util.Log
import kotlin.concurrent.thread

/**
 * Runs native ByeDPI (ciadpi) in an isolated Android process (:dpi).
 * Stopping this service terminates the process cleanly so ByeDPI's global C state
 * is reset before switching to another DPI strategy.
 */
open class ByeDpiProcessService : Service() {

    private var workerThread: Thread? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        if (action == ACTION_STOP) {
            shutdownAndExit()
            return START_NOT_STICKY
        }

        val port = intent?.getIntExtra(EXTRA_PORT, DEFAULT_PORT) ?: DEFAULT_PORT
        val strategyArgs = intent?.getStringArrayExtra(EXTRA_ARGS) ?: emptyArray()

        if (workerThread?.isAlive == true) {
            // Process is single-use for ByeDPI C state; exit and let controller restart fresh.
            shutdownAndExit()
            return START_NOT_STICKY
        }

        val protectSockFile = java.io.File(filesDir, "protect.sock")

        val fullArgs = buildList {
            add("ciadpi")
            add("-i")
            add("127.0.0.1")
            add("-p")
            add(port.toString())
            add("-X")          // Disable IPv6 AAAA resolution in ByeDPI on IPv4 networks
            add("-I")
            add("0.0.0.0")     // Force pure AF_INET outbound sockets instead of AF_INET6 [::]
            if (protectSockFile.exists()) {
                add("-P")
                add(protectSockFile.absolutePath)
            }
            addAll(strategyArgs)
        }.toTypedArray()

        workerThread = thread(start = true, name = "byedpi-native") {
            try {
                Log.i(TAG, "Launching ByeDPI on 127.0.0.1:$port")
                ByeDpiNative.jniStartProxy(fullArgs)
            } catch (t: Throwable) {
                Log.e(TAG, "ByeDPI native error", t)
            } finally {
                stopSelf()
                Process.killProcess(Process.myPid())
            }
        }

        return START_NOT_STICKY
    }

    override fun onDestroy() {
        shutdownAndExit()
        super.onDestroy()
    }

    private fun shutdownAndExit() {
        runCatching { ByeDpiNative.jniStopProxy() }
        stopSelf()
        Process.killProcess(Process.myPid())
    }

    companion object {
        private const val TAG = "ByeDpiProcessService"
        const val ACTION_START = "com.dotproxy.app.BYEDPI_START"
        const val ACTION_STOP = "com.dotproxy.app.BYEDPI_STOP"
        const val EXTRA_PORT = "port"
        const val EXTRA_ARGS = "args"
        const val DEFAULT_PORT = 10808
        const val PROBE_PORT = 10809
    }
}

/**
 * Second isolated process (:dpiprobe) used exclusively by the background auto-picker
 * so strategy probing does not disrupt the active VPN ByeDPI process.
 */
class ByeDpiProbeService : ByeDpiProcessService()
