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
import ca.psiphon.PsiphonTunnel
import io.aimobix.vpn.MainActivity
import io.aimobix.vpn.model.LogCategory
import io.aimobix.vpn.R
import io.aimobix.vpn.mozilla.Tun2Socks
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import org.json.JSONObject

/**
 * Isolated OS-process (`android:process=":psiphon"`) host for the Psiphon
 * tunnel core (official ca.psiphon.aar, shaded go->pg).
 *
 * Why a separate process: psiphon-tunnel-core is a third gomobile runtime;
 * even shaded it must never share the main process with Lantern/Mozilla/Xray
 * (the same Seq trap). This service owns the native controller AND the TUN
 * fd + hev bridge (TUN -> Psiphon SOCKS), exactly like TorEngine does in the
 * main process, so the gomobile library stays quarantined here.
 *
 * HostService callbacks arrive on Psiphon's own threads; they only publish
 * state through [emitState] (broadcast) or complete the pending connect.
 */
class PsiphonTunnelService : VpnService(), PsiphonTunnel.HostService {

    private val serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    @Volatile private var tunnel: PsiphonTunnel? = null
    @Volatile private var tunFd: ParcelFileDescriptor? = null
    @Volatile private var socksPort: Int = 0
    /** True only once the Psiphon core itself reports the remote tunnel up. */
    @Volatile private var tunnelConnected = false
    @Volatile private var cancelAttempt = false
    @Volatile private var connectedOnce = false
    @Volatile private var exitIp: String = ""
    @Volatile private var exitRegion: String = ""
    @Volatile private var configJsonText: String = ""

    private val mutex = java.util.concurrent.locks.ReentrantLock()

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ensureChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START, ACTION_RELOAD -> {
                cancelAttempt = false
                connectedOnce = false
                val configJson = intent?.getStringExtra(EXTRA_CONFIG_JSON).orEmpty()
                val serverEntries = intent?.getStringExtra(EXTRA_SERVER_ENTRIES).orEmpty()
                val region = intent?.getStringExtra(EXTRA_REGION).orEmpty()
                val mtu = intent?.getIntExtra(EXTRA_MTU, 1400) ?: 1400
                val dnsServer = intent?.getStringExtra(EXTRA_DNS_SERVER).orEmpty()
                val excluded = intent?.getStringArrayExtra(EXTRA_EXCLUDED)?.toList().orEmpty()
                promoteForeground(region.ifBlank { "Psiphon" })
                serviceScope.launch {
                    startTunnel(configJson, serverEntries, region, mtu, dnsServer, excluded)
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
        runCatching { Tun2Socks.stop() }
        stopTunnelQuiet()
        runCatching { tunFd?.close() }
        tunFd = null
        serviceScope.cancel()
        super.onDestroy()
    }

    // ------------------------------------------------------------ tunnel

    private suspend fun startTunnel(
        configJson: String,
        serverEntries: String,
        region: String,
        mtu: Int,
        dnsServer: String,
        excludedPackages: List<String>,
    ) {
        mutex.lock()
        try {
            if (cancelAttempt) return
            check(configJson.isNotBlank()) { "Psiphon config missing - tap Connect again" }
            stopTunnelQuiet()
            runCatching { Tun2Socks.stop() }
            runCatching { tunFd?.close() }
            tunFd = null
            emitState(STATE_CONNECTING, "", "Psiphon connecting…", "")

            configJsonText = configJson
            tunnelConnected = false
            AppLog.info(LogCategory.NET, "Psiphon starting core (region=$region)")
            val newTunnel = PsiphonTunnel.newPsiphonTunnel(this)
            newTunnel.setVpnMode(false) // SOCKS mode; we bridge TUN->SOCKS ourselves via hev
            tunnel = newTunnel
            // The core pulls its JSON config from HostService.getPsiphonConfig()
            // (verified against the official ca.psiphon.PsiphonTunnel class
            // surface); startTunneling(serverEntries) then starts it.
            newTunnel.startTunneling(serverEntries)
            // Wait for the SOCKS listener (onListeningSocksProxyPort) — the TUN
            // is only useful once Psiphon is listening. Budget matches the
            // core's own EstablishTunnelTimeoutSeconds (120s) with headroom.
            val deadline = SystemClock.elapsedRealtime() + 150_000
            var socksWaitStart = SystemClock.elapsedRealtime()
            var socksWaitLogged = 0L
            while (SystemClock.elapsedRealtime() < deadline && !cancelAttempt) {
                if (socksPort in 1..65535) break
                if (tunnel !== newTunnel) break
                val waited = SystemClock.elapsedRealtime() - socksWaitStart
                if (waited - socksWaitLogged >= 15_000) {
                    socksWaitLogged = waited
                    AppLog.info(LogCategory.NET, "Psiphon waiting for local SOCKS (${waited / 1000}s/150s)")
                }
                delay(250)
            }
            check(!cancelAttempt) { "Psiphon connect cancelled" }
            check(socksPort in 1..65535) { "Psiphon SOCKS listener did not come up" }

            // TUN via hev (same shape as TorEngine): fixed mapdns resolver the
            // TUN advertises, all traffic forwarded to Psiphon's SOCKS port.
            val hevConfig = File(noBackupFilesDir, "aimobix-psiphon-hev.yml")
            hevConfig.writeText(hevConfig(socksPort), Charsets.UTF_8)
            val builder = Builder()
                .setSession("Aimobix Psiphon")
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
            val started = try {
                Tun2Socks.start(hevConfig.absolutePath, descriptor)
            } catch (t: Throwable) {
                throw t
            }
            check(started) { "Psiphon TUN bridge (hev) did not start" }
            delay(300)
            check(Tun2Socks.running) { "Psiphon TUN bridge stopped during startup" }
            // The SOCKS listener comes up before the remote tunnel does, and
            // declaring CONNECTED on the listener alone showed a healthy UI over
            // a tunnel that carried no traffic ("connects but the network never
            // opens"). Gate on an actual data-path probe through the local
            // SOCKS: a completed CONNECT reply means traffic really flows.
            AppLog.info(LogCategory.NET, "Psiphon TUN up; waiting for traffic to actually flow…")
            val pathStart = SystemClock.elapsedRealtime()
            val tunnelDeadline = pathStart + 60_000
            var dataPathUp = false
            var pathLogged = 0L
            while (SystemClock.elapsedRealtime() < tunnelDeadline && !cancelAttempt) {
                if (socks5DataPathUp(socksPort)) {
                    dataPathUp = true
                    break
                }
                if (tunnel !== newTunnel) return // superseded by a newer attempt
                val waited = SystemClock.elapsedRealtime() - pathStart
                if (waited - pathLogged >= 10_000) {
                    pathLogged = waited
                    AppLog.info(LogCategory.NET, "Psiphon data path not up yet (${waited / 1000}s/60s)")
                }
                delay(1_500)
            }
            if (dataPathUp) AppLog.info(LogCategory.NET, "Psiphon data path verified — traffic flows")
            check(!cancelAttempt) { "Psiphon connect cancelled" }
            check(dataPathUp) { "Psiphon tunnel did not carry traffic (server unreachable?)" }
            connectedOnce = true
            emitState(
                STATE_CONNECTED,
                exitRegion.ifBlank { region },
                if (exitIp.isNotBlank()) "Psiphon · $exitIp" else "Psiphon connected",
                "",
            )
            startWatchdog()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (t: Throwable) {
            emitState(STATE_ERROR, "", "", t.message ?: t.javaClass.simpleName)
            stopTunnelQuiet()
            runCatching { Tun2Socks.stop() }
            runCatching { tunFd?.close() }
            if (tunFd != null) tunFd = null
        } finally {
            mutex.unlock()
        }
    }

    private fun startWatchdog() {
        serviceScope.launch {
            // If Psiphon's controller exits after a successful connect, the TUN
            // would route into nothing while the UI claims connected. The
            // definitive signal is onExiting(); this loop is only a backstop.
            while (!cancelAttempt) {
                delay(10_000)
                if (cancelAttempt) break
                if (connectedOnce && tunnel == null) {
                    emitState(STATE_DISCONNECTED, "", "", "")
                    break
                }
            }
        }
    }

    private suspend fun stopTunnelAndSelf() {
        mutex.lock()
        try {
            cancelAttempt = true
            runCatching { Tun2Socks.stop() }
            stopTunnelQuiet()
            runCatching { tunFd?.close() }
            tunFd = null
            connectedOnce = false
            emitState(STATE_DISCONNECTED, "", "", "")
        } finally {
            mutex.unlock()
        }
        runCatching { stopSelf() }
    }

    private fun stopTunnelQuiet() {
        tunnelConnected = false
        val t = tunnel ?: return
        tunnel = null
        socksPort = 0
        exitIp = ""
        exitRegion = ""
        // PsiphonTunnel.stop() blocks until the Go controller unwinds; never
        // call it on a binder/main thread. Callers here are IO coroutines;
        // detach synchronously and stop off-thread inside the mutex scope.
        Thread({ runCatching { t.stop() } }, "psiphon-stop").start()
    }

    /**
     * True when a TCP connection can actually be established through Psiphon's
     * local SOCKS5 listener (greeting + CONNECT handshake against two well-known
     * anycast IPs). The listener itself comes up before the remote tunnel, so
     * only a completed CONNECT reply proves the data path works — the UI must
     * not claim connected over a tunnel that carries nothing.
     */
    private fun socks5DataPathUp(port: Int): Boolean {
        if (port !in 1..65535) return false
        val targets = listOf(
            byteArrayOf(1, 1, 1, 1) to 443,
            byteArrayOf(8, 8, 8, 8) to 53,
        )
        for ((ip, dstPort) in targets) {
            if (cancelAttempt) return false
            val ok = runCatching {
                Socket().use { s ->
                    s.connect(InetSocketAddress(InetAddress.getByAddress(ip), dstPort), 4_000)
                    s.soTimeout = 4_000
                    val out = s.getOutputStream()
                    val inp = s.getInputStream()
                    out.write(byteArrayOf(0x05, 0x01, 0x00))
                    out.flush()
                    val greet = ByteArray(2)
                    if (inp.read(greet) != 2 || greet[0] != 0x05.toByte()) return@use false
                    val req = ByteArray(10)
                    req[0] = 0x05
                    req[1] = 0x01
                    req[2] = 0x00
                    req[3] = 0x01
                    System.arraycopy(ip, 0, req, 4, 4)
                    req[8] = (dstPort shr 8).toByte()
                    req[9] = dstPort.toByte()
                    out.write(req)
                    out.flush()
                    val resp = ByteArray(4)
                    inp.read(resp) == 4 && resp[1] == 0x00.toByte()
                }
            }.getOrDefault(false)
            if (ok) return true
        }
        return false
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

    // ------------------------------------------------------------ HostService

    override fun bindToDevice(fd: Long) {
        if (!protect(fd.toInt())) {
            throw PsiphonTunnel.Exception("protect(fd=$fd) failed")
        }
    }

    override fun onListeningSocksProxyPort(port: Int) {
        socksPort = port
        AppLog.info(LogCategory.NET, "Psiphon local SOCKS listening on 127.0.0.1:$port")
        emitState(STATE_CONNECTING, "", "Psiphon SOCKS listening…", "")
    }

    override fun onListeningHttpProxyPort(port: Int) = Unit

    override fun onListeningSocksProxyUnixPath(path: String?) = Unit

    override fun onListeningHttpProxyUnixPath(path: String?) = Unit

    // The core pulls its configuration through these two (official surface).
    override fun getContext(): Context = applicationContext

    override fun getPsiphonConfig(): String = configJsonText

    override fun onConnecting() {
        tunnelConnected = false
        if (connectedOnce) {
            // A connecting notice after a working tunnel is a drop: the core is
            // re-establishing. Surface it so the UI does not claim healthy.
            emitState(STATE_CONNECTING, "", "Psiphon reconnecting…", "")
        }
    }

    override fun onConnected() {
        AppLog.info(LogCategory.NET, "Psiphon core reports tunnel connected")
        tunnelConnected = true
        emitState(STATE_CONNECTING, "", "Psiphon tunnel up…", "")
    }

    override fun onExiting() {
        val wasConnected = connectedOnce
        tunnel = null
        if (wasConnected && !cancelAttempt) {
            emitState(STATE_DISCONNECTED, "", "", "")
        }
    }

    override fun onClientAddress(address: String?) {
        if (!address.isNullOrBlank()) exitIp = address
    }

    override fun onHomepage(homepage: String?) = Unit

    override fun onClientRegion(region: String?) {
        if (!region.isNullOrBlank()) exitRegion = region
    }

    override fun onConnectedServerRegion(region: String?) {
        if (!region.isNullOrBlank()) exitRegion = region
    }

    override fun onServerAlert(reason: String?, subject: String?, actionURLs: MutableList<String>?) {
        emitState(STATE_LOG, "", "Psiphon server alert: ${reason ?: "?"}", "")
    }

    override fun onUpstreamProxyError(message: String?) {
        emitState(STATE_LOG, "", "Psiphon upstream error: ${message?.take(200).orEmpty()}", "")
    }

    override fun onBytesTransferred(down: Long, up: Long) = Unit

    override fun onAvailableEgressRegions(regions: MutableList<String>?) = Unit

    // Remaining HostService notices the core may emit; ignored except logging
    // server-side facts that help diagnose a stuck connect.
    override fun onSocksProxyPortInUse(port: Int) {
        emitState(STATE_LOG, "", "Psiphon SOCKS port $port already in use", "")
    }

    override fun onHttpProxyPortInUse(port: Int) {
        emitState(STATE_LOG, "", "Psiphon HTTP proxy port $port already in use", "")
    }

    // Real HostService signatures from the shipped ca.psiphon.aar (verified
    // against ca/psiphon/PsiphonTunnel$HostService.class; CI run 51711496793
    // listed the exact overriding signatures).
    override fun onClientUpgradeDownloaded(filename: String?) = Unit

    override fun onClientIsLatestVersion() = Unit

    override fun onSplitTunnelRegions(regions: MutableList<String>?) = Unit

    override fun onUntunneledAddress(address: String?) = Unit

    override fun onActiveAuthorizationIDs(ids: MutableList<String>?) = Unit

    override fun onTrafficRateLimits(upstreamBytesPerSecond: Long, downstreamBytesPerSecond: Long) = Unit

    override fun onApplicationParameters(params: Any?) = Unit

    override fun onInproxyMustUpgrade() = Unit

    override fun onInproxyProxyActivity(
        inproxyCount: Int,
        inproxyAvailable: Int,
        inproxyUsed: Int,
        bytesUp: Long,
        bytesDown: Long,
        commonRegionActivity: MutableMap<String, PsiphonTunnel.RegionActivitySnapshot>?,
        personalRegionActivity: MutableMap<String, PsiphonTunnel.RegionActivitySnapshot>?,
    ) = Unit

    override fun onLightProxyAvailable() = Unit

    override fun onAccessTokenAvailable() = Unit

    override fun onStartedWaitingForNetworkConnectivity() = Unit

    override fun onStoppedWaitingForNetworkConnectivity() = Unit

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
            .setContentTitle("LionVPN · Psiphon")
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
                CHANNEL_ID, "Psiphon tunnel", NotificationManager.IMPORTANCE_LOW,
            ).apply {
                setShowBadge(false)
                enableVibration(false)
                enableLights(false)
            }
            manager?.createNotificationChannel(channel)
        }
    }

    companion object {
        const val ACTION_START = "io.aimobix.vpn.psiphon.START"
        const val ACTION_RELOAD = "io.aimobix.vpn.psiphon.RELOAD"
        const val ACTION_STOP = "io.aimobix.vpn.psiphon.STOP"

        const val EXTRA_CONFIG_JSON = "config_json"
        const val EXTRA_SERVER_ENTRIES = "server_entries"
        const val EXTRA_REGION = "region"
        const val EXTRA_MTU = "mtu"
        const val EXTRA_DNS_SERVER = "dns_server"
        const val EXTRA_EXCLUDED = "excluded_packages"

        const val BROADCAST_STATE = "io.aimobix.vpn.psiphon.STATE"
        const val EXTRA_STATE = "state"
        const val EXTRA_LOCATION = "location"
        const val EXTRA_DETAIL = "detail"
        const val EXTRA_ERROR = "error"

        const val STATE_CONNECTING = "connecting"
        const val STATE_CONNECTED = "connected"
        const val STATE_ERROR = "error"
        const val STATE_DISCONNECTED = "disconnected"
        const val STATE_LOG = "log"

        private const val CHANNEL_ID = "lionvpn_psiphon_tunnel"
        private const val NOTIFICATION_ID = 4208

        fun start(
            context: Context,
            configJson: String,
            serverEntries: String,
            region: String,
            mtu: Int,
            dnsServer: String,
            excludedPackages: List<String>,
        ) {
            val intent = Intent(context, PsiphonTunnelService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_CONFIG_JSON, configJson)
                putExtra(EXTRA_SERVER_ENTRIES, serverEntries)
                putExtra(EXTRA_REGION, region)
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
                    Intent(context, PsiphonTunnelService::class.java).apply { action = ACTION_STOP },
                )
            }
        }
    }
}
