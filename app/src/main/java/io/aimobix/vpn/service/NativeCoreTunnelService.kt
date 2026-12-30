package io.aimobix.vpn.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import io.aimobix.vpn.MainActivity
import io.aimobix.vpn.R
import io.aimobix.vpn.mozilla.Tun2Socks
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import java.io.File
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Shared isolated-process host for the native-binary config cores.
 *
 * The ELF lives in its own `android:process`
 * next to the TUN, started via `ProcessBuilder`, readiness is the loopback
 * SOCKS listener (not log parsing), and the TUN is only established AFTER the
 * core answers a SOCKS greeting — so a broken core never blackholes the
 * device. A crash in the Go/Rust core cannot take the app down.
 *
 * Subclasses supply only the binary name, listener port and argv shape.
 */
abstract class NativeCoreTunnelService : VpnService() {

    protected abstract val coreTag: String
    protected abstract val coreBinaryName: String
    protected abstract val socksPort: Int

    /** argv passed to the ELF for a normal run; [dataDir] is the writable per-core home. */
    protected abstract fun runArgs(configPath: String, dataDir: String): List<String>

    /** Optional pre-flight (e.g. `mihomo -t -f cfg`); throw to abort the connect. */
    protected open fun preflight(exe: File, configPath: String, dataDir: File) {}

    /** Per-method broadcast channels so two cores never cross-talk. */
    protected open val broadcastStateAction: String = BROADCAST_STATE
    protected open val broadcastProbeAction: String = BROADCAST_PROBE

    private val serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val processRef = AtomicReference<Process?>(null)
    @Volatile private var tunFd: ParcelFileDescriptor? = null
    @Volatile private var cancelAttempt = false
    @Volatile private var runningNow = false
    private var logJob: Job? = null
    // Coroutine mutex (NOT ReentrantLock): startTunnel/stopTunnelAndSelf suspend,
    // so they can resume on a different thread than the one that locked; ReentrantLock
    // only unlocks from its owner thread and throws IllegalMonitorStateException.
    private val mutex = kotlinx.coroutines.sync.Mutex()

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ensureChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START, ACTION_RELOAD -> {
                cancelAttempt = false
                val configPath = intent?.getStringExtra(EXTRA_CONFIG).orEmpty()
                val label = intent?.getStringExtra(EXTRA_LABEL).orEmpty().ifBlank { coreTag }
                val mtu = intent?.getIntExtra(EXTRA_MTU, 1400) ?: 1400
                val dnsServer = intent?.getStringExtra(EXTRA_DNS_SERVER).orEmpty()
                val excluded = intent?.getStringArrayExtra(EXTRA_EXCLUDED)?.toList().orEmpty()
                promoteForeground("$coreTag · $label")
                serviceScope.launch { startTunnel(configPath, label, mtu, dnsServer, excluded) }
            }
            ACTION_PROBE -> {
                val configPath = intent?.getStringExtra(EXTRA_CONFIG).orEmpty()
                val tag = intent?.getStringExtra(EXTRA_TAG).orEmpty()
                serviceScope.launch { runProbe(configPath, tag) }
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
        stopProcessQuiet()
        runCatching { Tun2Socks.stop() }
        runCatching { tunFd?.close() }
        tunFd = null
        logJob?.cancel()
        serviceScope.cancel()
        super.onDestroy()
    }

    // ------------------------------------------------------------ tunnel

    /** The bundled ELF, shipped as jniLibs/<abi>/lib<name>.so. */
    protected fun binaryFile(): File? {
        val path = applicationInfo.nativeLibraryDir ?: return null
        val file = File(path, coreBinaryName)
        return file.takeIf { it.isFile && it.canExecute() }
    }

    private suspend fun startTunnel(
        configPath: String,
        label: String,
        mtu: Int,
        dnsServer: String,
        excludedPackages: List<String>,
    ) = mutex.withLock {
        try {
            if (cancelAttempt) return@withLock
            stopProcessQuiet()
            runCatching { Tun2Socks.stop() }
            runCatching { tunFd?.close() }
            tunFd = null
            val exe = binaryFile()
                ?: throw IllegalStateException("$coreTag binary ($coreBinaryName) is not bundled for this ABI")
            val cfg = File(configPath)
            check(cfg.isFile) { "$coreTag config missing: $configPath" }
            val dataDir = File(filesDir, "$coreTag/data").apply { mkdirs() }
            val configHome = File(dataDir, "config").apply { mkdirs() }
            emitState(STATE_CONNECTING, label, "$coreTag connecting…", "")

            preflight(exe, cfg.absolutePath, dataDir)
            check(!cancelAttempt) { "$coreTag connect cancelled" }

            val pb = ProcessBuilder(listOf(exe.absolutePath) + runArgs(cfg.absolutePath, dataDir.absolutePath)).apply {
                directory(dataDir)
                redirectErrorStream(true)
                environment()["HOME"] = dataDir.absolutePath
                environment()["XDG_CONFIG_HOME"] = configHome.absolutePath
            }
            val proc = pb.start()
            processRef.set(proc)
            startLogReader(proc)
            val alive = waitForSocksReady(proc, STARTUP_BUDGET_MS)
            check(!cancelAttempt) { "$coreTag connect cancelled" }
            check(alive) {
                if (!proc.isAlive) "$coreTag exited during startup (see log)"
                else "$coreTag listener did not come up"
            }
            // Only now that the core carries traffic, bring the TUN up.
            val hevFile = File(noBackupFilesDir, "aimobix-$coreTag-hev.yml")
            hevFile.writeText(hevConfig(mtu), Charsets.UTF_8)
            val builder = Builder()
                .setSession("Aimobix $coreTag")
                .setMtu(mtu.coerceIn(1280, 9000))
                .addAddress("172.19.0.1", 30)
                .addRoute("0.0.0.0", 0)
                .addDnsServer(dnsServer.ifBlank { "172.19.0.2" })
                .addAddress("fdfe:dcba:9876::1", 126)
                .addRoute("::", 0)
            runCatching { builder.addDisallowedApplication(packageName) }
            for (pkg in excludedPackages) {
                if (pkg.isNotBlank() && pkg != packageName) runCatching { builder.addDisallowedApplication(pkg) }
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) runCatching { builder.setMetered(false) }
            val descriptor = builder.establish() ?: throw IllegalStateException("VPN permission revoked")
            tunFd = descriptor
            if (cancelAttempt) {
                runCatching { descriptor.close() }
                return@withLock
            }
            val started = Tun2Socks.start(hevFile.absolutePath, descriptor)
            check(started) { "$coreTag TUN bridge (hev) did not start" }
            delay(300)
            check(Tun2Socks.running) { "$coreTag TUN bridge stopped during startup" }
            runningNow = true
            emitState(STATE_CONNECTED, label, "$coreTag connected", "")
            startWatchdog(proc)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (t: Throwable) {
            emitState(STATE_ERROR, "", "", t.message ?: t.javaClass.simpleName)
            stopProcessQuiet()
            runCatching { Tun2Socks.stop() }
            runCatching { tunFd?.close() }
            tunFd = null
        }
    }

    // ------------------------------------------------------------ probing

    /**
     * Probe one profile: spawn the core with a single-outbound config, wait
     * for the loopback listener, then time a real HTTPS request through it
     * (4 well-known targets raced so one blocked host cannot hide a good
     * path) and tear the process down. Emits BROADCAST_PROBE with the ms.
     */
    private suspend fun runProbe(configPath: String, tag: String) {
        val exe = binaryFile() ?: return emitProbe(tag, -1L)
        val cfg = File(configPath)
        if (!cfg.isFile) return emitProbe(tag, -1L)
        val dataDir = File(filesDir, "$coreTag/probe").apply { mkdirs() }
        val probeHome = File(dataDir, "config").apply { mkdirs() }
        val proc = runCatching {
            ProcessBuilder(listOf(exe.absolutePath) + runArgs(cfg.absolutePath, dataDir.absolutePath)).apply {
                directory(dataDir)
                redirectErrorStream(true)
                environment()["HOME"] = dataDir.absolutePath
                environment()["XDG_CONFIG_HOME"] = probeHome.absolutePath
            }.start()
        }.getOrNull() ?: return emitProbe(tag, -1L)
        val probeRef = AtomicReference<Process?>(proc)
        try {
            val deadline = SystemClock.elapsedRealtime() + PROBE_LISTENER_BUDGET_MS
            var ready = false
            while (SystemClock.elapsedRealtime() < deadline && !cancelAttempt) {
                if (!proc.isAlive) break
                if (socksReady()) {
                    ready = true
                    break
                }
                delay(250)
            }
            if (!ready) return emitProbe(tag, -1L)
            val started = SystemClock.elapsedRealtime()
            val ms = raceThroughSocks(PROBE_TOTAL_BUDGET_MS)
            emitProbe(tag, if (ms > 0) minOf(ms, SystemClock.elapsedRealtime() - started) else -1L)
        } finally {
            runCatching {
                probeRef.get()?.destroy()
                if (probeRef.get()?.waitFor(1, TimeUnit.SECONDS) == false) probeRef.get()?.destroyForcibly()
            }
            runCatching { cfg.delete() }
        }
    }

    /** 4-target HTTPS race through the loopback listener; returns first success ms or -1. */
    private fun raceThroughSocks(budgetMs: Long): Long {
        val targets = listOf(
            "cp.cloudflare.com" to "/generate_204",
            "www.gstatic.com" to "/generate_204",
            "www.google.com" to "/generate_204",
            "1.1.1.1" to "/cdn-cgi/trace",
        )
        val deadline = SystemClock.elapsedRealtime() + budgetMs
        val result = AtomicInteger(-1)
        val threads = targets.map { (host, path) ->
            Thread {
                try {
                    val startedAt = SystemClock.elapsedRealtime()
                    val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", socksPort))
                    val remaining = (deadline - SystemClock.elapsedRealtime()).toInt().coerceAtLeast(500)
                    val conn = URL("https://$host$path").openConnection(proxy) as java.net.HttpURLConnection
                    conn.connectTimeout = remaining
                    conn.readTimeout = remaining
                    conn.instanceFollowRedirects = false
                    val code = conn.responseCode
                    conn.disconnect()
                    if (code in 200..399) {
                        result.compareAndSet(-1, (SystemClock.elapsedRealtime() - startedAt).toInt())
                    }
                } catch (_: Throwable) {
                    // Losing target in the race.
                }
            }.apply { isDaemon = true; name = "probe-${coreTag}" }
        }
        threads.forEachIndexed { i, t ->
            t.start()
            if (i < threads.lastIndex) runCatching { Thread.sleep(120) }
        }
        while (result.get() < 0 && SystemClock.elapsedRealtime() < deadline) {
            runCatching { Thread.sleep(50) }
        }
        threads.forEach { t ->
            runCatching { t.interrupt() }
            runCatching { t.join(200) }
        }
        return result.get().toLong()
    }

    private fun emitProbe(tag: String, delayMs: Long) {
        val intent = Intent(broadcastProbeAction).apply {
            setPackage(packageName)
            putExtra(EXTRA_TAG, tag)
            putExtra(EXTRA_DELAY_MS, delayMs)
        }
        runCatching { sendBroadcast(intent) }
    }

    // ------------------------------------------------------------ readiness

    private suspend fun waitForSocksReady(proc: Process, budgetMs: Long): Boolean {
        val deadline = SystemClock.elapsedRealtime() + budgetMs
        while (SystemClock.elapsedRealtime() < deadline && !cancelAttempt) {
            if (!proc.isAlive) return false
            if (socksReady()) return true
            delay(500)
        }
        return socksReady()
    }

    private fun socksReady(): Boolean = runCatching {
        Socket().use { socket ->
            socket.connect(InetSocketAddress("127.0.0.1", socksPort), 300)
            socket.soTimeout = 300
            socket.getOutputStream().write(byteArrayOf(5, 1, 0))
            socket.getOutputStream().flush()
            val reply = socket.getInputStream().read()
            val version = socket.getInputStream().read()
            reply == 5 && (version == 0 || version == 2)
        }
    }.getOrDefault(false)

    private fun startLogReader(proc: Process) {
        logJob?.cancel()
        logJob = serviceScope.launch(Dispatchers.IO) {
            runCatching {
                proc.inputStream.bufferedReader().useLines { lines ->
                    lines.forEach { line ->
                        if (line.isNotBlank() && isActive && !cancelAttempt) {
                            emitState(STATE_LOG, "", "[$coreTag] ${line.take(500)}", "")
                        }
                    }
                }
            }
        }
    }

    private fun startWatchdog(proc: Process) {
        serviceScope.launch {
            while (!cancelAttempt && proc.isAlive) delay(10_000)
            if (!cancelAttempt && runningNow && !proc.isAlive) {
                emitState(STATE_DISCONNECTED, "", "", "")
            }
        }
    }

    private suspend fun stopTunnelAndSelf() {
        mutex.withLock {
            cancelAttempt = true
            runCatching { Tun2Socks.stop() }
            stopProcessQuiet()
            runCatching { tunFd?.close() }
            tunFd = null
            runningNow = false
            logJob?.cancel()
            emitState(STATE_DISCONNECTED, "", "", "")
        }
        runCatching { stopSelf() }
    }

    private fun stopProcessQuiet() {
        val proc = processRef.getAndSet(null) ?: return
        runCatching {
            proc.destroy()
            if (!proc.waitFor(2, TimeUnit.SECONDS)) {
                proc.destroyForcibly()
                proc.waitFor(2, TimeUnit.SECONDS)
            }
        }
    }

    private fun hevConfig(mtu: Int): String = """
            tunnel:
              mtu: ${mtu.coerceIn(1280, 9000)}
            socks5:
              address: '127.0.0.1'
              port: $socksPort
              udp: 'udp'
            mapdns:
              address: 172.19.0.2
              port: 53
              network: 198.18.0.0
              netmask: 255.254.0.0
              cache-size: 10000
            misc:
              connect-timeout: 30000
              tcp-read-write-timeout: 300000
              udp-read-write-timeout: 30000
              max-session-count: 3000
        """.trimIndent() + "\n"

    // ------------------------------------------------------------ notify

    private fun emitState(state: String, location: String, detail: String, error: String) {
        val intent = Intent(broadcastStateAction).apply {
            setPackage(packageName)
            putExtra(EXTRA_STATE, state)
            putExtra(EXTRA_LOCATION, location)
            putExtra(EXTRA_DETAIL, detail)
            putExtra(EXTRA_ERROR, error)
        }
        runCatching { sendBroadcast(intent) }
    }

    private fun promoteForeground(text: String) {
        val notification = buildNotification(text)
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                ServiceCompat.startForeground(
                    this, notificationId(), notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED,
                )
            } else {
                startForeground(notificationId(), notification)
            }
        }
    }

    protected open fun notificationId(): Int = 4210

    private fun buildNotification(text: String): Notification {
        val pending = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, channelId())
            .setSmallIcon(R.drawable.ic_vpn_notification)
            .setContentTitle("LionVPN · $coreTag")
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(pending)
            .build()
    }

    protected open fun channelId(): String = "lionvpn_${coreTag}_tunnel"

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                channelId(), "$coreTag tunnel", NotificationManager.IMPORTANCE_LOW,
            ).apply {
                setShowBadge(false)
                enableVibration(false)
                enableLights(false)
            }
            manager?.createNotificationChannel(channel)
        }
    }

    companion object {
        const val ACTION_START = "io.aimobix.vpn.nativecore.START"
        const val ACTION_RELOAD = "io.aimobix.vpn.nativecore.RELOAD"
        const val ACTION_STOP = "io.aimobix.vpn.nativecore.STOP"
        const val ACTION_PROBE = "io.aimobix.vpn.nativecore.PROBE"

        const val EXTRA_CONFIG = "config"
        const val EXTRA_LABEL = "label"
        const val EXTRA_MTU = "mtu"
        const val EXTRA_DNS_SERVER = "dns_server"
        const val EXTRA_EXCLUDED = "excluded_packages"
        const val EXTRA_TAG = "tag"
        const val EXTRA_DELAY_MS = "delay_ms"

        const val BROADCAST_STATE = "io.aimobix.vpn.nativecore.STATE"
        const val BROADCAST_PROBE = "io.aimobix.vpn.nativecore.PROBE_RESULT"
        const val EXTRA_STATE = "state"
        const val EXTRA_LOCATION = "location"
        const val EXTRA_DETAIL = "detail"
        const val EXTRA_ERROR = "error"

        const val STATE_CONNECTING = "connecting"
        const val STATE_CONNECTED = "connected"
        const val STATE_ERROR = "error"
        const val STATE_DISCONNECTED = "disconnected"
        const val STATE_LOG = "log"

        private const val STARTUP_BUDGET_MS = 60_000L
        private const val PROBE_LISTENER_BUDGET_MS = 12_000L
        private const val PROBE_TOTAL_BUDGET_MS = 10_000L

        internal fun startCore(
            context: Context,
            serviceClass: Class<*>,
            configPath: String,
            label: String,
            mtu: Int,
            dnsServer: String,
            excludedPackages: List<String>,
        ) {
            val intent = Intent(context, serviceClass).apply {
                action = ACTION_START
                putExtra(EXTRA_CONFIG, configPath)
                putExtra(EXTRA_LABEL, label)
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

        internal fun stopCore(context: Context, serviceClass: Class<*>) {
            runCatching {
                context.startService(
                    Intent(context, serviceClass).apply { action = ACTION_STOP },
                )
            }
        }

        internal fun probeCore(context: Context, serviceClass: Class<*>, configPath: String, tag: String) {
            runCatching {
                context.startService(
                    Intent(context, serviceClass).apply {
                        action = ACTION_PROBE
                        putExtra(EXTRA_CONFIG, configPath)
                        putExtra(EXTRA_TAG, tag)
                    },
                )
            }
        }
    }
}
