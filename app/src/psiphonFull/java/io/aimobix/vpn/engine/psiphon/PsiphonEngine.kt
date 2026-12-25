package io.aimobix.vpn.engine.psiphon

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
import io.aimobix.vpn.service.AppLog
import io.aimobix.vpn.service.ConnectTrace
import io.aimobix.vpn.service.PsiphonTunnelService
import io.aimobix.vpn.service.VpnStateBus
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Psiphon method: official psiphon-tunnel-core (shaded go->pg) in the
 * isolated `:psiphon` process, TUN bridged by hev (same shape as Tor).
 *
 * Config essentials are ported from MLM VPN's proven buildPsiphonConfig:
 * production server-list URLs + signature keys, Iran tactics, alternate
 * DNS resolvers. No account, no keys to manage — Psiphon is free.
 */
class PsiphonEngine : VpnMethodEngine {

    override val descriptor: VpnMethodDescriptor = VpnMethodDescriptor(
        id = ID,
        nameFa = "سایفون",
        nameEn = "Psiphon",
        engineTag = "Psiphon",
        supportsConfigs = false,
        supportsMethodSettings = true,
        supportsAuthWebView = false,
        isAvailable = BuildConfig.PSIPHON_CORE_BUNDLED,
        isComingSoon = false,
    )

    override val capabilities: MethodCapabilities = MethodCapabilities(
        // Psiphon resolves DNS itself (with the alternate-port resolvers);
        // the global domain rule-set is not enforced inside it.
        supportsCustomAdBlockList = false,
        supportsEncryptedDns = false, // core's own resolver, not the TUN's DNS field
        supportsIpv6Dns = false,
        supportsSplitTunnel = true,
        supportsAutoMtu = false,
        hasBuiltInAdFilter = false,
        isVpnTunnel = true,
        supportsCustomIpDns = false,
    )

    override val isCoreBundled: Boolean = BuildConfig.PSIPHON_CORE_BUNDLED

    @Volatile private var appContext: Context? = null
    @Volatile private var currentPolicy: GlobalVpnPolicy = GlobalVpnPolicy()
    @Volatile private var tunnelUp: Boolean = false
    @Volatile private var activeLocation: String = ""
    @Volatile private var receiverRegistered: Boolean = false
    @Volatile private var pendingConnect: CompletableDeferred<Result<String>>? = null
    @Volatile private var pendingStop: CompletableDeferred<Unit>? = null

    private val stateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action != PsiphonTunnelService.BROADCAST_STATE) return
            val state = intent.getStringExtra(PsiphonTunnelService.EXTRA_STATE).orEmpty()
            val location = intent.getStringExtra(PsiphonTunnelService.EXTRA_LOCATION).orEmpty()
            val detail = intent.getStringExtra(PsiphonTunnelService.EXTRA_DETAIL).orEmpty()
            val error = intent.getStringExtra(PsiphonTunnelService.EXTRA_ERROR).orEmpty()
            when (state) {
                PsiphonTunnelService.STATE_CONNECTING -> {
                    if (location.isNotBlank()) activeLocation = location
                    if (detail.isNotBlank()) VpnStateBus.updateDetail(detail)
                }
                PsiphonTunnelService.STATE_CONNECTED -> {
                    tunnelUp = true
                    if (location.isNotBlank()) {
                        activeLocation = location
                        VpnStateBus.updateLocation(location)
                    }
                    if (detail.isNotBlank()) VpnStateBus.updateDetail(detail)
                    pendingConnect?.complete(Result.success(location))
                    AppLog.info(LogCategory.NET, "Psiphon tunnel UP ($detail)")
                }
                PsiphonTunnelService.STATE_ERROR -> {
                    val msg = error.ifBlank { "Psiphon tunnel error" }
                    AppLog.error(LogCategory.NET, "Psiphon tunnel error: $msg")
                    tunnelUp = false
                    val pending = pendingConnect
                    if (pending != null && !pending.isCompleted) {
                        pending.complete(Result.failure(IllegalStateException(msg)))
                    } else {
                        VpnStateBus.setError(msg)
                    }
                }
                PsiphonTunnelService.STATE_DISCONNECTED -> {
                    val wasUp = tunnelUp
                    tunnelUp = false
                    pendingStop?.complete(Unit)
                    val pending = pendingConnect
                    if (pending != null && !pending.isCompleted) {
                        pending.complete(Result.failure(IllegalStateException("Psiphon tunnel stopped")))
                    } else if (wasUp) {
                        VpnStateBus.setDisconnected()
                    }
                }
                PsiphonTunnelService.STATE_LOG -> {
                    if (detail.isNotBlank()) AppLog.info(LogCategory.NET, "[:psiphon] $detail")
                }
            }
        }
    }

    private fun ensureReceiver(context: Context) {
        if (receiverRegistered) return
        synchronized(this) {
            if (receiverRegistered) return
            val ctx = context.applicationContext
            val filter = IntentFilter(PsiphonTunnelService.BROADCAST_STATE)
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
        check(isCoreBundled) { "Psiphon core (ca.psiphon.aar) is not bundled in this build" }

        val settings = PsiphonSettingsStore.load(ctx)
        val configJson = PsiphonConfigBuilder.build(
            context = ctx,
            socksPort = PsiphonConfigBuilder.SOCKS_PORT,
            egressRegion = settings.egressRegion,
            tunnelProtocol = "",
        )
        val serverEntries = loadServerEntries(ctx)
        val mtu = 1400
        val excluded = policy.effectiveExcludedPackages(ctx.packageName).toList()

        AppLog.info(LogCategory.NET, "Psiphon connect: region=${settings.egressRegion.ifBlank { "auto" }}")
        ConnectTrace.record("Psiphon connect")

        val deferred = CompletableDeferred<Result<String>>()
        pendingConnect = deferred
        VpnStateBus.updateDetail("Psiphon connecting…")
        PsiphonTunnelService.start(
            context = ctx,
            configJson = configJson,
            serverEntries = serverEntries,
            region = settings.egressRegion,
            mtu = mtu,
            dnsServer = "172.19.0.2",
            excludedPackages = excluded,
        )
        val result = withTimeoutOrNull(180_000L) { deferred.await() }
            ?: throw IllegalStateException("Psiphon connect timed out")
        result.getOrThrow()
        }
    }

    override suspend fun stop() = withContext(Dispatchers.IO) {
        val ctx = appContext ?: return@withContext
        val stopped = CompletableDeferred<Unit>()
        pendingStop = stopped
        PsiphonTunnelService.stop(ctx)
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

    /**
     * Bundled server entries (hex) shipped by the core. The tunnel core works
     * with an empty string too (it falls back to its compiled-in list and the
     * remote list fetch), but MLM ships entries for the fastest first connect.
     * We keep it empty and rely on RemoteServerListURLs — documented behavior
     * of psiphon-tunnel-core.
     */
    private fun loadServerEntries(context: Context): String = ""

    companion object {
        const val ID = "psiphon"
    }
}
