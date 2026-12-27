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
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Isolated OS-process (`android:process=":aether"`) host for the Aether
 * Rust binary (Cloudflare WARP / MASQUE).
 *
 * MLM runs the same binary as a child process from its main process; here
 * the binary lives in `:aether` next to its TUN so a Rust crash can never
 * take the app down, and the hev bridge (TUN -> Aether SOCKS) is owned by
 * the same process that owns the core.
 *
 * Readiness: the binary logs its SOCKS listener line; we poll the local
 * SOCKS port (TCP connect + SOCKS5 greeting) instead of parsing logs, so
 * a log-format change in the binary cannot wedge the connect. The TUN is
 * established only AFTER the core carries traffic (a TUN up first would
 * blackhole the whole device for the scan duration).
 */
class AetherTunnelService : VpnService() {

    private val serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val processRef = AtomicReference<Process?>(null)
    @Volatile private var tunFd: ParcelFileDescriptor? = null
    @Volatile private var cancelAttempt = false
    @Volatile private var runningNow = false
    private var logJob: Job? = null
    // Suspending mutex, NOT a ReentrantLock: startTunnel/stopTunnelAndSelf are
    // coroutines that resume on a different thread than the one that locked, and
    // a ReentrantLock only unlocks from its owner thread — that mismatch threw
    // IllegalMonitorStateException and killed every Aether connect attempt.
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
                val protocol = intent?.getStringExtra(EXTRA_PROTOCOL).orEmpty().ifBlank { "masque" }
                val transport = intent?.getStringExtra(EXTRA_TRANSPORT).orEmpty().ifBlank { "h3" }
                val mtu = intent?.getIntExtra(EXTRA_MTU, 1400) ?: 1400
                val dnsServer = intent?.getStringExtra(EXTRA_DNS_SERVER).orEmpty()
                val excluded = intent?.getStringArrayExtra(EXTRA_EXCLUDED)?.toList().orEmpty()
                promoteForeground("Aether · $protocol")
                serviceScope.launch { startTunnel(protocol, transport, mtu, dnsServer, excluded) }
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

    /** The bundled Rust binary, shipped as jniLibs/<abi>/libaether.so. */
    private fun binaryFile(): File? {
        val path = applicationInfo.nativeLibraryDir ?: return null
        val file = File(path, "libaether.so")
        return file.takeIf { it.isFile && it.canExecute() }
    }

    private suspend fun startTunnel(
        protocol: String,
        transport: String,
        mtu: Int,
        dnsServer: String,
        excludedPackages: List<String>,
    ) {
        mutex.lock()
        try {
            if (cancelAttempt) return
            stopProcessQuiet()
            runCatching { Tun2Socks.stop() }
            runCatching { tunFd?.close() }
            tunFd = null
            val exe = binaryFile()
                ?: throw IllegalStateException("Aether binary (libaether.so) is not bundled for this ABI")
            emitState(STATE_CONNECTING, "", "Aether · $protocol connecting…", "")
            val dataDir = File(filesDir, "aether/data").apply { mkdirs() }
            val options = io.aimobix.vpn.engine.aether.AetherOptions(
                protocol = protocol,
                transport = transport,
            )
            val env = options.toEnv(System.getenv(), dataDir.absolutePath, SOCKS_PORT)
            val pb = ProcessBuilder(exe.absolutePath).apply {
                directory(dataDir)
                redirectErrorStream(true)
                environment().clear()
                environment().putAll(env)
            }
            val proc = pb.start()
            processRef.set(proc)
            startLogReader(proc)
            val alive = waitForSocksReady(proc, 180_000L)
            check(!cancelAttempt) { "Aether connect cancelled" }
            check(alive) {
                if (!proc.isAlive) "Aether exited during startup (see log)"
                else "Aether SOCKS listener did not come up"
            }
            // Only now, with the core carrying traffic, bring the TUN up.
            val hevConfig = File(noBackupFilesDir, "aimobix-aether-hev.yml")
            hevConfig.writeText(hevConfig(SOCKS_PORT), Charsets.UTF_8)
            val builder = Builder()
                .setSession("Aimobix Aether")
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
                return
            }
            val started = Tun2Socks.start(hevConfig.absolutePath, descriptor)
            check(started) { "Aether TUN bridge (hev) did not start" }
            delay(300)
            check(Tun2Socks.running) { "Aether TUN bridge stopped during startup" }
            runningNow = true
            emitState(STATE_CONNECTED, "Aether · $protocol", "Aether connected", "")
            startWatchdog(proc)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (t: Throwable) {
            emitState(STATE_ERROR, "", "", t.message ?: t.javaClass.simpleName)
            stopProcessQuiet()
            runCatching { Tun2Socks.stop() }
            runCatching { tunFd?.close() }
            tunFd = null
        } finally {
            mutex.unlock()
        }
    }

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
            socket.connect(InetSocketAddress("127.0.0.1", SOCKS_PORT), 300)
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
                            emitState(STATE_LOG, "", "[aether] ${line.take(500)}", "")
                        }
                    }
                }
            }
        }
    }

    private fun startWatchdog(proc: Process) {
        serviceScope.launch {
            while (!cancelAttempt && proc.isAlive) {
                delay(10_000)
            }
            if (!cancelAttempt && runningNow && !proc.isAlive) {
                emitState(STATE_DISCONNECTED, "", "", "")
            }
        }
    }

    private suspend fun stopTunnelAndSelf() {
        mutex.lock()
        try {
            cancelAttempt = true
            runCatching { Tun2Socks.stop() }
            stopProcessQuiet()
            runCatching { tunFd?.close() }
            tunFd = null
            runningNow = false
            logJob?.cancel()
            emitState(STATE_DISCONNECTED, "", "", "")
        } finally {
            mutex.unlock()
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

    private fun hevConfig(port: Int): String = """
            tunnel:
              mtu: 1400
            socks5:
              address: '127.0.0.1'
              port: $port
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
            .setContentTitle("LionVPN · Aether")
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
                CHANNEL_ID, "Aether tunnel", NotificationManager.IMPORTANCE_LOW,
            ).apply {
                setShowBadge(false)
                enableVibration(false)
                enableLights(false)
            }
            manager?.createNotificationChannel(channel)
        }
    }

    companion object {
        const val SOCKS_PORT = 20810
        const val ACTION_START = "io.aimobix.vpn.aether.START"
        const val ACTION_RELOAD = "io.aimobix.vpn.aether.RELOAD"
        const val ACTION_STOP = "io.aimobix.vpn.aether.STOP"

        const val EXTRA_PROTOCOL = "protocol"
        const val EXTRA_TRANSPORT = "transport"
        const val EXTRA_MTU = "mtu"
        const val EXTRA_DNS_SERVER = "dns_server"
        const val EXTRA_EXCLUDED = "excluded_packages"

        const val BROADCAST_STATE = "io.aimobix.vpn.aether.STATE"
        const val EXTRA_STATE = "state"
        const val EXTRA_LOCATION = "location"
        const val EXTRA_DETAIL = "detail"
        const val EXTRA_ERROR = "error"

        const val STATE_CONNECTING = "connecting"
        const val STATE_CONNECTED = "connected"
        const val STATE_ERROR = "error"
        const val STATE_DISCONNECTED = "disconnected"
        const val STATE_LOG = "log"

        private const val CHANNEL_ID = "lionvpn_aether_tunnel"
        private const val NOTIFICATION_ID = 4209

        fun start(
            context: Context,
            protocol: String,
            transport: String,
            mtu: Int,
            dnsServer: String,
            excludedPackages: List<String>,
        ) {
            val intent = Intent(context, AetherTunnelService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_PROTOCOL, protocol)
                putExtra(EXTRA_TRANSPORT, transport)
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

        fun stop(context: Context) {
            runCatching {
                context.startService(
                    Intent(context, AetherTunnelService::class.java).apply { action = ACTION_STOP },
                )
            }
        }
    }
}
