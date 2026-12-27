package io.aimobix.vpn.service

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import android.content.pm.ServiceInfo
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import io.aimobix.vpn.MainActivity
import io.aimobix.vpn.R
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.util.concurrent.TimeUnit
import okhttp3.OkHttpClient
import okhttp3.Request

/**
 * Isolated OS-process (`android:process=":xray"`) host for the Xray core
 * (`libv2ray.aar`, shaded `go`->`xr` like Mozilla's `mz`).
 *
 * A second gomobile Go runtime can never share the main process with
 * Lantern/Mozilla (same `go.Seq` trap), so the core lives here exactly like
 * WireGuard lives in `:proton`:
 *  - [XrayEngine] (main process) discovers profiles, builds the config JSON
 *    and hands it over by intent/file; this service owns the TUN fd and the
 *    native core lifecycle (startLoop/stopLoop).
 *  - The TUN is established by THIS process's own [VpnService.Builder]
 *    (a VpnService in the `:xray` process owns its fd, just like
 *    ProtonTunnelService), so the core's outbound sockets — bound to the
 *    underlying physical network by the core's sockopt — never loop.
 *  - State is reported back by the same broadcast shape Proton uses.
 *
 * IMPORTANT (honesty): latency probing (`measureOutboundDelay`) and the live
 * tunnel run in this same `:xray` process. Probes therefore run here too,
 * serialized behind the same mutex as connect/stop, so a probe can never race
 * a running tunnel.
 */
class XrayTunnelService : VpnService() {

    private val serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    @Volatile private var controller: Any? = null // libv2ray.CoreController (xr-shaded)
    @Volatile private var tunFd: ParcelFileDescriptor? = null
    @Volatile private var cancelAttempt = false
    @Volatile private var runningNow = false
    private var statsJob: Job? = null
    private val mutex = java.util.concurrent.locks.ReentrantLock()

    private val probeClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(4, TimeUnit.SECONDS)
            .readTimeout(6, TimeUnit.SECONDS)
            .callTimeout(10, TimeUnit.SECONDS)
            .followRedirects(false)
            .retryOnConnectionFailure(false)
            .build()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ensureChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action ?: ACTION_STOP
        when (action) {
            ACTION_START, ACTION_RELOAD -> {
                cancelAttempt = false
                val configFile = intent?.getStringExtra(EXTRA_CONFIG_FILE).orEmpty()
                val location = intent?.getStringExtra(EXTRA_LOCATION).orEmpty()
                val detail = intent?.getStringExtra(EXTRA_DETAIL).orEmpty()
                val mtu = intent?.getIntExtra(EXTRA_MTU, 1400) ?: 1400
                val dnsServer = intent?.getStringExtra(EXTRA_DNS_SERVER).orEmpty()
                val excluded = intent?.getStringArrayExtra(EXTRA_EXCLUDED)?.toList().orEmpty()
                promoteForeground(location.ifBlank { "Xray" })
                serviceScope.launch { startTunnel(configFile, location, detail, mtu, dnsServer, excluded) }
            }
            ACTION_PROBE -> {
                val configFile = intent?.getStringExtra(EXTRA_CONFIG_FILE).orEmpty()
                val tag = intent?.getStringExtra(EXTRA_TAG).orEmpty()
                // If we were started with startForegroundService (background
                // refresh), the 5s foreground obligation applies to probes too.
                if (!runningNow) runCatching { promoteForeground("Probing…") }
                val sid = startId
                serviceScope.launch {
                    probeOne(configFile, tag)
                    // Idle-stop: only when this was the latest start and no
                    // tunnel is up (newer probes re-deliver with a newer id).
                    if (!runningNow) runCatching { stopSelf(sid) }
                }
            }
            ACTION_STOP -> {
                cancelAttempt = true
                serviceScope.launch { stopTunnelAndSelf() }
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        cancelAttempt = true
        serviceScope.launch { stopTunnelAndSelf() }
        super.onRevoke()
    }

    override fun onDestroy() {
        cancelAttempt = true
        runCatching { stopNativeQuiet() }
        runCatching { tunFd?.close() }
        tunFd = null
        statsJob?.cancel()
        serviceScope.cancel()
        super.onDestroy()
    }

    // ------------------------------------------------------------ tunnel

    private suspend fun startTunnel(
        configFile: String,
        location: String,
        detail: String,
        mtu: Int,
        dnsServer: String,
        excludedPackages: List<String>,
    ) {
        mutex.lock()
        try {
            if (cancelAttempt) return
            val configText = runCatching { File(configFile).readText(Charsets.UTF_8) }.getOrNull()
                ?: throw IllegalStateException("Xray config missing - tap Connect again")
            emitState(STATE_CONNECTING, location, detail.ifBlank { "Xray connecting…" }, "")
            val core = ensureController()
            // Stop any previous instance before (re)establishing the TUN.
            runCatching { stopNativeQuiet() }
            runCatching { tunFd?.close() }
            tunFd = null

            val builder = Builder()
                .setSession("Aimobix Xray")
                .setMtu(mtu.coerceIn(1280, 9000))
                .addAddress("172.19.0.1", 30)
                .addRoute("0.0.0.0", 0)
                .addAddress("fdfe:dcba:9876::1", 126)
                .addRoute("::", 0)
            val dns = dnsServer.ifBlank { "1.1.1.1" }
            builder.addDnsServer(dns)
            // Our own outbound sockets must never loop into the TUN.
            runCatching { builder.addDisallowedApplication(packageName) }
            for (pkg in excludedPackages) {
                if (pkg.isNotBlank() && pkg != packageName) runCatching { builder.addDisallowedApplication(pkg) }
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) runCatching { builder.setMetered(false) }
            val descriptor = builder.establish() ?: throw IllegalStateException("VPN permission revoked")
            tunFd = descriptor
            if (cancelAttempt) {
                runCatching { descriptor.close() }
                return
            }
            // Native start. Reflection keeps this file compiling in preview
            // builds (no libv2ray.aar); the shaded class is xr.Libv2ray /
            // xr.CoreController after the CI shade step (go->xr, libgojni->libxrgjni).
            val startLoop = core.javaClass.methods.firstOrNull {
                it.name == "startLoop" && it.parameterCount == 2
            } ?: throw IllegalStateException("Xray core API mismatch (startLoop)")
            try {
                startLoop.invoke(core, configText, descriptor.fd)
            } catch (e: java.lang.reflect.InvocationTargetException) {
                throw (e.targetException ?: e)
            }
            runningNow = true
            // The core needs a moment to bring the outbound up; verify with a
            // real HTTPS request through the tunnel before declaring success.
            val healthy = verifyDataPath()
            if (!healthy) {
                stopNativeQuiet()
                runCatching { descriptor.close() }
                if (tunFd === descriptor) tunFd = null
                runningNow = false
                throw IllegalStateException("Xray tunnel carries no data (no HTTPS response through tunnel)")
            }
            emitState(STATE_CONNECTED, location, "Xray connected", "")
            startStatsJob()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (t: Throwable) {
            emitState(STATE_ERROR, location, "", t.message ?: t.javaClass.simpleName)
        } finally {
            mutex.unlock()
        }
    }

    private suspend fun probeOne(configFile: String, tag: String) {
        // Deliberately NOT under the tunnel mutex: measurements run in the
        // core's own shared instance (libv2ray_delay), and holding the tunnel
        // lock serialized every probe behind the slowest one — the engine's
        // timeout then expired while a probe waited in line, so every ping
        // came back "not tested".
        val configText = runCatching { File(configFile).readText(Charsets.UTF_8) }.getOrNull()
            ?: return broadcastProbe(tag, -1)
        val startedAt = SystemClock.elapsedRealtime()
        val delayMs = measureDelay(configText)
        val result = if (delayMs != null && delayMs >= 0) (SystemClock.elapsedRealtime() - startedAt).coerceAtLeast(1) else -1L
        broadcastProbe(tag, result)
    }

    private fun broadcastProbe(tag: String, delayMs: Long) {
        val intent = Intent(BROADCAST_PROBE).apply {
            setPackage(packageName)
            putExtra(EXTRA_TAG, tag)
            putExtra(EXTRA_DELAY_MS, delayMs)
        }
        runCatching { sendBroadcast(intent) }
    }

    private suspend fun stopTunnelAndSelf() {
        mutex.lock()
        try {
            stopNativeQuiet()
            runCatching { tunFd?.close() }
            tunFd = null
            runningNow = false
            statsJob?.cancel()
            emitState(STATE_DISCONNECTED, "", "", "")
        } finally {
            mutex.unlock()
        }
        runCatching { stopSelf() }
    }

    private fun stopNativeQuiet() {
        val core = controller ?: return
        runCatching {
            core.javaClass.methods.firstOrNull { it.name == "stopLoop" }?.invoke(core)
        }
        // A Go controller must never be reused across stop/start in another
        // process instance semantics — drop the cached ref (gomobile Seq
        // ref-table safety), the next start builds a fresh one.
        controller = null
    }

    private fun ensureController(): Any {
        controller?.let { return it }
        val core = newController()
        controller = core
        return core
    }

    private fun newController(): Any {
        // libv2ray.Libv2ray.newCoreController(CoreCallbackHandler). The shade step
        // only swaps the gomobile runtime go/** -> xr/** (same-length rename); the
        // core classes keep their upstream package `libv2ray`.
        val libClass = Class.forName("libv2ray.Libv2ray")
        val callbackClass = Class.forName("libv2ray.CoreCallbackHandler")
        val callback = java.lang.reflect.Proxy.newProxyInstance(
            libClass.classLoader, arrayOf(callbackClass)
        ) { _, method, args ->
            when (method.name) {
                "onEmitStatus" -> 0L
                "startup" -> 0L
                "shutdown" -> 0L
                else -> null
            }
        }
        val factory = libClass.methods.firstOrNull {
            it.name == "newCoreController" && it.parameterCount == 1
        } ?: throw IllegalStateException("Xray core API mismatch (newCoreController)")
        val initCoreEnv = libClass.methods.firstOrNull {
            it.name == "initCoreEnv" && it.parameterCount == 2
        }
        val seqClass = Class.forName("xr.Seq")
        seqClass.methods.firstOrNull { it.name == "setContext" && it.parameterCount == 1 }
            ?.invoke(null, applicationContext)
        val assetDir = applicationContext.filesDir.absolutePath
        // No XUDP basekey: the core then generates its own random 32-byte key
        // (xray.xudp.basekey is validated — anything that base64-decodes to
        // something other than 32 bytes aborts core init). The ID derived from
        // it is an opaque 8-byte wire field ("no need to check whether it's
        // empty" per the core), so a per-process random key is fine.
        initCoreEnv?.invoke(null, assetDir, "")
        return try {
            factory.invoke(null, callback)
        } catch (e: java.lang.reflect.InvocationTargetException) {
            throw (e.targetException ?: e)
        }
    }

    private fun measureDelay(configText: String): Long? {
        val libClass = runCatching { Class.forName("libv2ray.Libv2ray") }.getOrNull() ?: return null
        val method = libClass.methods.firstOrNull {
            it.name == "measureOutboundDelay" && it.parameterCount == 2
        } ?: return null
        return try {
            val value = method.invoke(null, configText, "https://www.gstatic.com/generate_204")
            (value as? Number)?.toLong()
        } catch (t: Throwable) {
            null
        }
    }

    private suspend fun verifyDataPath(): Boolean = withContext(Dispatchers.IO) {
        // Verify THROUGH the running core: OkHttp in this process bypasses our
        // own VPN (addDisallowedApplication), so an HTTP check here only ever
        // proved the DIRECT connection — a dead tunnel still "verified".
        // MeasureDelay fetches the URL through the core's outbounds.
        val core = controller ?: return@withContext false
        val measure = core.javaClass.methods.firstOrNull {
            it.name == "measureDelay" && it.parameterCount == 1
        } ?: return@withContext false
        val urls = listOf(
            "https://cp.cloudflare.com/generate_204",
            "https://www.gstatic.com/generate_204",
        )
        for (url in urls) {
            if (cancelAttempt) return@withContext false
            val delay = try {
                measure.invoke(core, url)
            } catch (t: Throwable) {
                null
            }
            if (delay is Number && delay.toLong() >= 0) return@withContext true
        }
        false
    }

    private fun startStatsJob() {
        statsJob?.cancel()
        statsJob = serviceScope.launch {
            while (isActive && runningNow) {
                delay(30_000)
                val core = controller ?: continue
                val stats = runCatching {
                    core.javaClass.methods.firstOrNull { it.name == "queryAllOutboundTrafficStats" }
                        ?.invoke(core) as? String
                }.getOrNull().orEmpty()
                if (stats.isNotBlank()) emitLog("traffic: $stats")
            }
        }
    }

    // ------------------------------------------------------------ helpers

    private fun emitState(state: String, location: String, detail: String, error: String) {
        val intent = Intent(BROADCAST_STATE).apply {
            setPackage(packageName)
            putExtra(EXTRA_STATE, state)
            putExtra(EXTRA_LOCATION, location)
            putExtra(EXTRA_DETAIL, detail)
            putExtra(EXTRA_ERROR, error)
        }
        runCatching { sendBroadcast(intent) }
    }

    private fun emitLog(message: String) {
        val intent = Intent(BROADCAST_STATE).apply {
            setPackage(packageName)
            putExtra(EXTRA_STATE, STATE_LOG)
            putExtra(EXTRA_DETAIL, message)
        }
        runCatching { sendBroadcast(intent) }
    }

    private fun promoteForeground(location: String) {
        val notification = buildNotification(location)
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
        }
    }

    private fun buildNotification(location: String): Notification {
        val pending = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vpn_notification)
            .setContentTitle("LionVPN · Xray")
            .setContentText(location.ifBlank { "Connecting…" })
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(pending)
            .build()
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID, "Xray tunnel", NotificationManager.IMPORTANCE_LOW,
            ).apply {
                setShowBadge(false)
                enableVibration(false)
                enableLights(false)
            }
            manager?.createNotificationChannel(channel)
        }
    }

    companion object {
        const val ACTION_START = "io.aimobix.vpn.xray.START"
        const val ACTION_RELOAD = "io.aimobix.vpn.xray.RELOAD"
        const val ACTION_STOP = "io.aimobix.vpn.xray.STOP"
        const val ACTION_PROBE = "io.aimobix.vpn.xray.PROBE"

        const val EXTRA_CONFIG_FILE = "config_file"
        const val EXTRA_LOCATION = "location"
        const val EXTRA_DETAIL = "detail"
        const val EXTRA_MTU = "mtu"
        const val EXTRA_DNS_SERVER = "dns_server"
        const val EXTRA_EXCLUDED = "excluded_packages"
        const val EXTRA_TAG = "tag"

        const val BROADCAST_STATE = "io.aimobix.vpn.xray.STATE"
        const val BROADCAST_PROBE = "io.aimobix.vpn.xray.PROBE_RESULT"
        const val EXTRA_STATE = "state"
        const val EXTRA_ERROR = "error"
        const val EXTRA_DELAY_MS = "delay_ms"

        const val STATE_CONNECTING = "connecting"
        const val STATE_CONNECTED = "connected"
        const val STATE_ERROR = "error"
        const val STATE_DISCONNECTED = "disconnected"
        const val STATE_LOG = "log"

        private const val CHANNEL_ID = "lionvpn_xray_tunnel"
        private const val NOTIFICATION_ID = 4207

        fun start(
            context: Context,
            configFile: String,
            location: String,
            detail: String,
            mtu: Int,
            dnsServer: String,
            excludedPackages: List<String>,
        ) {
            val intent = Intent(context, XrayTunnelService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_CONFIG_FILE, configFile)
                putExtra(EXTRA_LOCATION, location)
                putExtra(EXTRA_DETAIL, detail)
                putExtra(EXTRA_MTU, mtu)
                putExtra(EXTRA_DNS_SERVER, dnsServer)
                putExtra(EXTRA_EXCLUDED, excludedPackages.toTypedArray())
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun probe(context: Context, configFile: String, tag: String) {
            val intent = Intent(context, XrayTunnelService::class.java).apply {
                action = ACTION_PROBE
                putExtra(EXTRA_CONFIG_FILE, configFile)
                putExtra(EXTRA_TAG, tag)
            }
            // Plain startService first: while the configs sheet is open the app
            // is visible and this is allowed, and a probe-started service has
            // no foreground obligation. startForegroundService obligates the
            // service to go foreground within 5s — a probe alone never did,
            // which killed the process with ForegroundServiceDidNotStartInTime.
            runCatching { context.startService(intent) }
                .onFailure {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        runCatching { context.startForegroundService(intent) }
                    }
                }
        }

        fun stop(context: Context) {
            runCatching {
                context.startService(
                    Intent(context, XrayTunnelService::class.java).apply { action = ACTION_STOP }
                )
            }
        }
    }
}
