package com.dotproxy.app.engine

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.os.Process
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicInteger

/**
 * Controls lifecycle of the isolated ByeDPI native processes (:dpi and :dpiprobe)
 * with deterministic child-PID cleanup for slower Android TV CPUs and rotating probe ports.
 */
class ByeDpiController(private val context: Context) {

    private val probePortCounter = AtomicInteger(0)

    fun nextProbePort(): Int {
        val offset = (probePortCounter.getAndIncrement() and 0x7FFFFFFF) % 20
        return ByeDpiProcessService.PROBE_PORT + offset
    }

    suspend fun startMain(args: List<String>, port: Int = ByeDpiProcessService.DEFAULT_PORT): Boolean {
        return startService(ByeDpiProcessService::class.java, ":dpi", args, port)
    }

    suspend fun stopMain() {
        stopServiceAndWait(ByeDpiProcessService::class.java, ":dpi", ByeDpiProcessService.DEFAULT_PORT)
    }

    suspend fun startProbe(args: List<String>, port: Int = ByeDpiProcessService.PROBE_PORT): Boolean {
        return startService(ByeDpiProbeService::class.java, ":dpiprobe", args, port)
    }

    suspend fun stopProbe(port: Int = ByeDpiProcessService.PROBE_PORT) {
        stopServiceAndWait(ByeDpiProbeService::class.java, ":dpiprobe", port)
    }

    private suspend fun startService(
        serviceClass: Class<out ByeDpiProcessService>,
        processSuffix: String,
        args: List<String>,
        port: Int
    ): Boolean = withContext(Dispatchers.IO) {
        stopServiceAndWait(serviceClass, processSuffix, port)

        val intent = Intent(context, serviceClass).apply {
            action = ByeDpiProcessService.ACTION_START
            putExtra(ByeDpiProcessService.EXTRA_PORT, port)
            putExtra(ByeDpiProcessService.EXTRA_ARGS, args.toTypedArray())
        }
        context.startService(intent)

        // Wait up to 3.0s for 127.0.0.1:port to bind
        repeat(30) {
            if (isPortOpen("127.0.0.1", port)) {
                return@withContext true
            }
            delay(100)
        }
        false
    }

    private suspend fun stopServiceAndWait(
        serviceClass: Class<out ByeDpiProcessService>,
        processSuffix: String,
        port: Int
    ) = withContext(Dispatchers.IO) {
        val targetProcessName = "${context.packageName}$processSuffix"
        val oldPid = findChildPid(targetProcessName)

        runCatching {
            context.stopService(Intent(context, serviceClass))
        }
        if (oldPid > 0 && oldPid != Process.myPid()) {
            runCatching { Process.killProcess(oldPid) }
        }

        // Wait until both old PID disappears and local port closes (up to 1.5s on slow Android TVs)
        repeat(15) {
            val alivePid = findChildPid(targetProcessName)
            val portStillOpen = isPortOpen("127.0.0.1", port)
            if ((alivePid <= 0 || alivePid != oldPid) && !portStillOpen) {
                return@withContext
            }
            if (oldPid > 0 && alivePid == oldPid) {
                runCatching { Process.killProcess(oldPid) }
            }
            delay(100)
        }
    }

    private fun findChildPid(processName: String): Int {
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager ?: return -1
        return runCatching {
            am.runningAppProcesses?.firstOrNull {
                it.uid == Process.myUid() && it.processName == processName
            }?.pid ?: -1
        }.getOrDefault(-1)
    }

    private fun isPortOpen(host: String, port: Int): Boolean {
        return runCatching {
            Socket().use { s ->
                s.connect(InetSocketAddress(host, port), 120)
                true
            }
        }.getOrDefault(false)
    }
}
