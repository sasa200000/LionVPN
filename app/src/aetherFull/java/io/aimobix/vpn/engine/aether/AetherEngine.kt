package io.aimobix.vpn.engine.aether

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.VpnService
import androidx.core.content.ContextCompat
import io.aimobix.vpn.BuildConfig
import io.aimobix.vpn.engine.core.MethodCapabilities
import io.aimobix.vpn.engine.core.VpnMethodEngine
import io.aimobix.vpn.model.GlobalVpnPolicy
import io.aimobix.vpn.model.LogCategory
import io.aimobix.vpn.model.ServerConfigItem
import io.aimobix.vpn.model.VpnMethodDescriptor
import io.aimobix.vpn.service.AetherTunnelService
import io.aimobix.vpn.service.AppLog
import io.aimobix.vpn.service.ConnectTrace
import io.aimobix.vpn.service.VpnStateBus
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Aether method (Cloudflare WARP / MASQUE): the Rust core in the isolated
 * `:aether` process, TUN bridged by hev. Same conductor pattern as
 * Xray/Psiphon: this engine only drives state, the service owns traffic.
 */
class AetherEngine : VpnMethodEngine {

    override val descriptor: VpnMethodDescriptor = VpnMethodDescriptor(
        id = ID,
        nameFa = "ایثر (وارپ)",
        nameEn = "Aether · WARP",
        engineTag = "WARP",
        supportsConfigs = false,
        supportsMethodSettings = true,
        supportsAuthWebView = false,
        isAvailable = BuildConfig.AETHER_CORE_BUNDLED,
        isComingSoon = false,
    )

    override val capabilities: MethodCapabilities = MethodCapabilities(
        supportsCustomAdBlockList = false,
        supportsEncryptedDns = false, // core resolves inside the tunnel
        supportsIpv6Dns = false,
        supportsSplitTunnel = true,
        supportsAutoMtu = false,
        hasBuiltInAdFilter = false,
        isVpnTunnel = true,
        supportsCustomIpDns = false,
    )

    override val isCoreBundled: Boolean = BuildConfig.AETHER_CORE_BUNDLED

    @Volatile private var appContext: Context? = null
    @Volatile private var currentPolicy: GlobalVpnPolicy = GlobalVpnPolicy()
    @Volatile private var tunnelUp: Boolean = false
    @Volatile private var activeLocation: String = ""
    @Volatile private var receiverRegistered: Boolean = false
    @Volatile private var pendingConnect: CompletableDeferred<Result<String>>? = null
    @Volatile private var pendingStop: CompletableDeferred<Unit>? = null

    private val stateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action != AetherTunnelService.BROADCAST_STATE) return
            val state = intent.getStringExtra(AetherTunnelService.EXTRA_STATE).orEmpty()
            val location = intent.getStringExtra(AetherTunnelService.EXTRA_LOCATION).orEmpty()
            val detail = intent.getStringExtra(AetherTunnelService.EXTRA_DETAIL).orEmpty()
            val error = intent.getStringExtra(AetherTunnelService.EXTRA_ERROR).orEmpty()
            when (state) {
                AetherTunnelService.STATE_CONNECTING -> {
                    if (detail.isNotBlank()) VpnStateBus.updateDetail(detail)
                }
                AetherTunnelService.STATE_CONNECTED -> {
                    tunnelUp = true
                    if (location.isNotBlank()) {
                        activeLocation = location
                        VpnStateBus.updateLocation(location)
                    }
                    if (detail.isNotBlank()) VpnStateBus.updateDetail(detail)
                    pendingConnect?.complete(Result.success(location))
                    AppLog.info(LogCategory.NET, "Aether tunnel UP ($detail)")
                }
                AetherTunnelService.STATE_ERROR -> {
                    val msg = error.ifBlank { "Aether tunnel error" }
                    AppLog.error(LogCategory.NET, "Aether tunnel error: $msg")
                    tunnelUp = false
                    val pending = pendingConnect
                    if (pending != null && !pending.isCompleted) {
                        pending.complete(Result.failure(IllegalStateException(msg)))
                    } else {
                        VpnStateBus.setError(msg)
                    }
                }
                AetherTunnelService.STATE_DISCONNECTED -> {
                    val wasUp = tunnelUp
                    tunnelUp = false
                    pendingStop?.complete(Unit)
                    val pending = pendingConnect
                    if (pending != null && !pending.isCompleted) {
                        pending.complete(Result.failure(IllegalStateException("Aether tunnel stopped")))
                    } else if (wasUp) {
                        VpnStateBus.setDisconnected()
                    }
                }
                AetherTunnelService.STATE_LOG -> {
                    if (detail.isNotBlank()) AppLog.info(LogCategory.NET, detail)
                }
            }
        }
    }

    private fun ensureReceiver(context: Context) {
        if (receiverRegistered) return
        synchronized(this) {
            if (receiverRegistered) return
            val ctx = context.applicationContext
            val filter = IntentFilter(AetherTunnelService.BROADCAST_STATE)
            ContextCompat.registerReceiver(
                ctx, stateReceiver, filter, ContextCompat.RECEIVER_EXPORTED,
            )
            receiverRegistered = true
        }
    }

    override suspend fun warmUp(context: Context) {
        appContext = context.applicationContext
        ensureReceiver(context)
    }

    override suspend fun start(
        vpnService: VpnService,
        createBuilder: () -> VpnService.Builder,
        policy: GlobalVpnPolicy,
    ) {
        withContext(Dispatchers.IO) {
        val ctx = vpnService.applicationContext
        appContext = ctx
        currentPolicy = policy
        ensureReceiver(ctx)
        check(isCoreBundled) { "Aether core (libaether.so) is not bundled in this build" }

        val settings = AetherSettingsStore.load(ctx)
        val excluded = policy.effectiveExcludedPackages(ctx.packageName).toList()
        AppLog.info(LogCategory.NET, "Aether connect: protocol=${settings.protocol} transport=${settings.transport}")
        ConnectTrace.record("Aether connect ${settings.protocol}/${settings.transport}")

        val deferred = CompletableDeferred<Result<String>>()
        pendingConnect = deferred
        VpnStateBus.updateDetail("Aether · ${settings.protocol} connecting…")
        AetherTunnelService.start(
            context = ctx,
            protocol = settings.protocol,
            transport = settings.transport,
            mtu = 1400,
            dnsServer = "172.19.0.2",
            excludedPackages = excluded,
        )
        val result = withTimeoutOrNull(200_000L) { deferred.await() }
            ?: throw IllegalStateException("Aether connect timed out")
        result.getOrThrow()
        }
    }

    override suspend fun stop() = withContext(Dispatchers.IO) {
        val ctx = appContext ?: return@withContext
        val stopped = CompletableDeferred<Unit>()
        pendingStop = stopped
        AetherTunnelService.stop(ctx)
        withTimeoutOrNull(8_000L) { stopped.await() }
        tunnelUp = false
        pendingStop = null
    }

    override suspend fun refreshConfig() = Unit

    override suspend fun applyPolicy(policy: GlobalVpnPolicy, restartIfNeeded: Boolean) {
        currentPolicy = policy
    }

    override suspend fun refreshServerConfigs(
        fetchRemote: Boolean,
        protocolFilter: String,
    ): List<ServerConfigItem> = emptyList()

    override suspend fun testServerConfigs(protocolFilter: String) = Unit

    override suspend fun testSingleServerConfig(tag: String) = Unit

    override suspend fun selectServerConfig(tag: String, protocolFilter: String?) = Unit

    override fun isRunning(): Boolean = tunnelUp

    override fun currentLocation(): String = activeLocation

    companion object {
        const val ID = "aether"
    }
}
