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
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import io.aimobix.vpn.MainActivity
import io.aimobix.vpn.R
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.BufferedReader
import java.io.StringReader
import java.util.concurrent.TimeUnit

/**
 * Isolated OS-process (`android:process=":windscribe"`) host for the
 * Windscribe WireGuard tunnel (official wireguard-android GoBackend).
 *
 * Same isolation rationale as `:proton`: the WireGuard Go runtime lives in
 * its own process, started/stopped here, with a real HTTPS data-path proof
 * before CONNECTED is declared. The .conf text arrives from
 * [io.aimobix.vpn.engine.windscribe.WindscribeEngine] (built from the
 * serverConfigs template + serverCredentials), never from the network.
 */
class WindscribeTunnelService : VpnService() {

    private val serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    @Volatile private var backend: GoBackend? = null
    @Volatile private var tunnelUp = false
    @Volatile private var cancelAttempt = false
    // Coroutine mutex (NOT ReentrantLock): start/stop suspend and can resume on a
    // different thread than the one that locked, which would throw IllegalMonitorStateException.
    private val mutex = kotlinx.coroutines.sync.Mutex()

    private val probeClient: OkHttpClient by lazy {
        OkHttpClient.Builder()
            .connectTimeout(4, TimeUnit.SECONDS)
            .readTimeout(6, TimeUnit.SECONDS)
            .callTimeout(10, TimeUnit.SECONDS)
            .followRedirects(false)
            .retryOnConnectionFailure(false)
            .build()
    }

    private val wgTunnel = object : Tunnel {
        override fun getName(): String = "lionvpn_windscribe"
        override fun onStateChange(newState: Tunnel.State) {
            tunnelUp = newState == Tunnel.State.UP
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ensureChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START, ACTION_RELOAD -> {
                cancelAttempt = false
                val wgConf = intent?.getStringExtra(EXTRA_WG_CONF).orEmpty()
                val location = intent?.getStringExtra(EXTRA_LOCATION).orEmpty()
                promoteForeground(location.ifBlank { "Windscribe" })
                serviceScope.launch { startTunnel(wgConf, location) }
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
        runCatching { backend?.setState(wgTunnel, Tunnel.State.DOWN, null) }
        tunnelUp = false
        serviceScope.cancel()
        super.onDestroy()
    }

    private suspend fun startTunnel(wgConfText: String, location: String) = mutex.withLock {
        try {
            if (cancelAttempt) return@withLock
            emitState(STATE_CONNECTING, location, "Windscribe connecting…", "")
            val goBackend = backend ?: GoBackend(applicationContext).also { backend = it }
            runCatching { goBackend.setState(wgTunnel, Tunnel.State.DOWN, null) }
            tunnelUp = false
            if (cancelAttempt) return
            val config = wgConfText.reader().use { reader ->
                Config.parse(BufferedReader(reader as? BufferedReader ?: StringReader(wgConfText)))
            }
            goBackend.setState(wgTunnel, Tunnel.State.UP, config)
            if (!tunnelUp) {
                // GoBackend sets UP synchronously on success; give the native
                // handshake a short window then verify by real traffic.
                var waited = 0
                while (!tunnelUp && waited < 3_000 && !cancelAttempt) {
                    delay(200)
                    waited += 200
                }
            }
            check(!cancelAttempt) { "Windscribe connect cancelled" }
            val healthy = verifyDataPath()
            if (!healthy) {
                runCatching { goBackend.setState(wgTunnel, Tunnel.State.DOWN, null) }
                tunnelUp = false
                throw IllegalStateException("Windscribe tunnel carries no data (no HTTPS response)")
            }
            emitState(STATE_CONNECTED, location, "Windscribe connected", "")
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (t: Throwable) {
            emitState(STATE_ERROR, location, "", t.message ?: t.javaClass.simpleName)
            runCatching { backend?.setState(wgTunnel, Tunnel.State.DOWN, null) }
            tunnelUp = false
        }
    }

    private suspend fun stopTunnelAndSelf() = mutex.withLock {
        cancelAttempt = true
        runCatching { backend?.setState(wgTunnel, Tunnel.State.DOWN, null) }
        tunnelUp = false
        emitState(STATE_DISCONNECTED, "", "", "")
        runCatching { stopSelf() }
    }

    private suspend fun verifyDataPath(): Boolean = withContext(Dispatchers.IO) {
        val deadline = SystemClock.elapsedRealtime() + 25_000
        val urls = listOf(
            "https://www.google.com/generate_204",
            "https://www.gstatic.com/generate_204",
            "https://cp.cloudflare.com/generate_204",
        )
        var attempt = 0
        while (SystemClock.elapsedRealtime() < deadline && !cancelAttempt) {
            attempt++
            for (url in urls) {
                val ok = runCatching {
                    val request = Request.Builder().url(url)
                        .header("Cache-Control", "no-cache")
                        .header("Connection", "close")
                        .head().build()
                    probeClient.newCall(request).execute().use { it.isSuccessful }
                }.getOrDefault(false)
                if (ok) return@withContext true
            }
            if (attempt >= 5) break
            delay(500)
        }
        false
    }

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
            .setContentTitle("LionVPN · Windscribe")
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
                CHANNEL_ID, "Windscribe tunnel", NotificationManager.IMPORTANCE_LOW,
            ).apply {
                setShowBadge(false)
                enableVibration(false)
                enableLights(false)
            }
            manager?.createNotificationChannel(channel)
        }
    }

    companion object {
        const val ACTION_START = "io.aimobix.vpn.windscribe.START"
        const val ACTION_RELOAD = "io.aimobix.vpn.windscribe.RELOAD"
        const val ACTION_STOP = "io.aimobix.vpn.windscribe.STOP"

        const val EXTRA_WG_CONF = "wg_conf"
        const val EXTRA_LOCATION = "location"

        const val BROADCAST_STATE = "io.aimobix.vpn.windscribe.STATE"
        const val EXTRA_STATE = "state"
        const val EXTRA_LOCATION2 = "location"
        const val EXTRA_DETAIL = "detail"
        const val EXTRA_ERROR = "error"

        const val STATE_CONNECTING = "connecting"
        const val STATE_CONNECTED = "connected"
        const val STATE_ERROR = "error"
        const val STATE_DISCONNECTED = "disconnected"

        private const val CHANNEL_ID = "lionvpn_windscribe_tunnel"
        private const val NOTIFICATION_ID = 4210

        fun start(context: Context, wgConf: String, location: String) {
            val intent = Intent(context, WindscribeTunnelService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_WG_CONF, wgConf)
                putExtra(EXTRA_LOCATION, location)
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
                    Intent(context, WindscribeTunnelService::class.java).apply { action = ACTION_STOP },
                )
            }
        }
    }
}
