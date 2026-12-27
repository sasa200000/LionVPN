package io.aimobix.vpn.engine.outline

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.VpnService
import androidx.core.content.ContextCompat
import io.aimobix.vpn.BuildConfig
import io.aimobix.vpn.engine.core.DnsConfigHelper
import io.aimobix.vpn.engine.core.MethodCapabilities
import io.aimobix.vpn.engine.core.VpnMethodEngine
import io.aimobix.vpn.engine.xray.XrayConfigBuilder
import io.aimobix.vpn.engine.xray.XrayProfile
import io.aimobix.vpn.engine.xray.XrayStore
import io.aimobix.vpn.model.GlobalVpnPolicy
import io.aimobix.vpn.model.LogCategory
import io.aimobix.vpn.model.ServerConfigItem
import io.aimobix.vpn.model.VpnMethodDescriptor
import io.aimobix.vpn.service.AppLog
import io.aimobix.vpn.service.ConnectTrace
import io.aimobix.vpn.service.VpnStateBus
import io.aimobix.vpn.service.XrayTunnelService
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * Outline method: Shadowsocks access keys — the free public lists in
 * [OutlineStore] plus any key the user pasted — through the patterniha Xray
 * core in the isolated `:xray` process.
 *
 * Follows the Xray method's pattern exactly: this engine lives in the MAIN
 * process as the conductor (key store, config JSON building, latency probing
 * via the :xray service's measureOutboundDelay, state-bus publishing) while
 * the native core, TUN fd and traffic all live in [XrayTunnelService]. The
 * key store differs — Outline keys are plain `ss://` links, so no subscription
 * JSON, just raw link lines with a raw.githubusercontent / jsDelivr fetch.
 */
class OutlineEngine : VpnMethodEngine {

    override val descriptor: VpnMethodDescriptor = VpnMethodDescriptor(
        id = ID,
        nameFa = "آوت‌لاین",
        nameEn = "Outline",
        engineTag = "Outline",
        supportsConfigs = true,
        supportsMethodSettings = true,
        supportsAuthWebView = false,
        isAvailable = BuildConfig.XRAY_CORE_BUNDLED,
        isComingSoon = false,
    )

    override val capabilities: MethodCapabilities = MethodCapabilities(
        // Same core and TUN path as the Xray method: the core answers DNS in
        // the tunnel, ad-blocking rides the global rule-set outbound.
        supportsCustomAdBlockList = false,
        supportsEncryptedDns = true,   // DoH/DoT endpoints go into the core dns.servers
        supportsIpv6Dns = true,
        supportsSplitTunnel = true,    // enforced on the :xray TUN builder
        supportsAutoMtu = true,
        hasBuiltInAdFilter = false,
        isVpnTunnel = true,
        supportsCustomIpDns = true,
    )

    override val isCoreBundled: Boolean = BuildConfig.XRAY_CORE_BUNDLED

    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    @Volatile private var appContext: Context? = null
    @Volatile private var currentPolicy: GlobalVpnPolicy = GlobalVpnPolicy()
    @Volatile private var tunnelUp: Boolean = false
    @Volatile private var activeLocation: String = ""
    @Volatile private var receiverRegistered: Boolean = false
    @Volatile private var pendingConnect: CompletableDeferred<Result<String>>? = null
    @Volatile private var pendingStop: CompletableDeferred<Unit>? = null

    private var probeJob: Job? = null

    /** tag -> delay ms (-1 = dead/untested) for the rows currently shown. */
    private val delays = ConcurrentHashMap<String, Int>()

    @Volatile private var cachedProfiles: List<XrayProfile> = emptyList()
    @Volatile private var cachedItems: List<ServerConfigItem> = emptyList()

    private val probeResults = ConcurrentHashMap<String, CompletableDeferred<Long>>()

    private val stateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                XrayTunnelService.BROADCAST_STATE -> {
                    val state = intent.getStringExtra(XrayTunnelService.EXTRA_STATE).orEmpty()
                    val location = intent.getStringExtra(XrayTunnelService.EXTRA_LOCATION).orEmpty()
                    val detail = intent.getStringExtra(XrayTunnelService.EXTRA_DETAIL).orEmpty()
                    val error = intent.getStringExtra(XrayTunnelService.EXTRA_ERROR).orEmpty()
                    when (state) {
                        XrayTunnelService.STATE_CONNECTING -> {
                            if (location.isNotBlank()) activeLocation = location
                            if (detail.isNotBlank()) VpnStateBus.updateDetail(detail)
                        }
                        XrayTunnelService.STATE_CONNECTED -> {
                            tunnelUp = true
                            if (location.isNotBlank()) {
                                activeLocation = location
                                VpnStateBus.updateLocation(location)
                            }
                            if (detail.isNotBlank()) VpnStateBus.updateDetail(detail)
                            pendingConnect?.complete(Result.success(location))
                            AppLog.info(LogCategory.NET, "Outline tunnel VERIFIED UP ($detail)")
                        }
                        XrayTunnelService.STATE_ERROR -> {
                            val msg = error.ifBlank { "Outline tunnel error" }
                            AppLog.error(LogCategory.NET, "Outline tunnel error: $msg")
                            tunnelUp = false
                            val pending = pendingConnect
                            if (pending != null && !pending.isCompleted) {
                                pending.complete(Result.failure(IllegalStateException(msg)))
                            } else {
                                VpnStateBus.setError(msg)
                            }
                        }
                        XrayTunnelService.STATE_DISCONNECTED -> {
                            val wasUp = tunnelUp
                            tunnelUp = false
                            pendingStop?.complete(Unit)
                            val pending = pendingConnect
                            if (pending != null && !pending.isCompleted) {
                                pending.complete(Result.failure(IllegalStateException("Outline tunnel stopped")))
                            } else if (wasUp) {
                                VpnStateBus.setDisconnected()
                            }
                        }
                        XrayTunnelService.STATE_LOG -> {
                            if (detail.isNotBlank()) AppLog.info(LogCategory.NET, "[:xray] $detail")
                        }
                    }
                }
                XrayTunnelService.BROADCAST_PROBE -> {
                    val tag = intent.getStringExtra(XrayTunnelService.EXTRA_TAG).orEmpty()
                    val delayMs = intent.getLongExtra(XrayTunnelService.EXTRA_DELAY_MS, -1L)
                    if (tag.isNotBlank()) {
                        delays[tag] = delayMs.toInt()
                        publishRows()
                    }
                    probeResults[tag]?.complete(delayMs)
                }
            }
        }
    }

    private fun ensureReceiver(context: Context) {
        if (receiverRegistered) return
        synchronized(this) {
            if (receiverRegistered) return
            val ctx = context.applicationContext
            val filter = IntentFilter().apply {
                addAction(XrayTunnelService.BROADCAST_STATE)
                addAction(XrayTunnelService.BROADCAST_PROBE)
            }
            ContextCompat.registerReceiver(
                ctx, stateReceiver, filter, ContextCompat.RECEIVER_EXPORTED,
            )
            receiverRegistered = true
        }
    }

    override suspend fun warmUp(context: Context) {
        val ctx = context.applicationContext
        appContext = ctx
        ensureReceiver(ctx)
        // Load the cache (no network) so the configs sheet is populated
        // immediately; the remote refresh happens on sheet open / connect.
        val profiles = runCatching { loadProfiles(ctx, fetchRemote = false) }.getOrDefault(emptyList())
        if (profiles.isNotEmpty()) publishRows()
    }

    override suspend fun start(
        vpnService: VpnService,
        createBuilder: () -> VpnService.Builder,
        policy: GlobalVpnPolicy,
    ) = withContext(Dispatchers.IO) {
        val ctx = vpnService.applicationContext
        appContext = ctx
        currentPolicy = policy
        ensureReceiver(ctx)
        check(isCoreBundled) { "Xray core (libv2ray.aar) is not bundled in this build" }

        val profiles = loadProfiles(ctx, fetchRemote = true)
        check(profiles.isNotEmpty()) { "No Outline keys available - refresh sources or paste a key" }
        val selected = OutlineStore.selectedTag(ctx)
        val target = resolveTarget(profiles, selected)
            ?: throw IllegalStateException("No usable Outline key selected")

        val dnsServers = resolveDnsServers(policy)
        val configText = tunnelConfig(target, dnsServers, policy)
        val configFile = writeConfigFile(ctx, target.tag, configText)
        val mtu = computeMtu(ctx, policy)
        val dnsForTun = dnsServers.firstOrNull { it.contains('.') && !it.startsWith("http") } ?: "1.1.1.1"
        val excluded = policy.effectiveExcludedPackages(ctx.packageName).toList()

        AppLog.info(
            LogCategory.NET,
            "Outline connect: ${target.method} ${target.server}:${target.serverPort} mtu=$mtu dns=$dnsForTun",
        )
        ConnectTrace.record("Outline connect ${target.tag}")

        val deferred = CompletableDeferred<Result<String>>()
        pendingConnect = deferred
        VpnStateBus.updateDetail("Outline · ${target.remarks.ifBlank { target.server }} …")
        XrayTunnelService.start(
            context = ctx,
            configFile = configFile.absolutePath,
            location = target.remarks.ifBlank { "${target.server}:${target.serverPort}" },
            detail = "Outline connecting…",
            mtu = mtu,
            dnsServer = dnsForTun,
            excludedPackages = excluded,
        )
        val result = withTimeoutOrNull(90_000L) { deferred.await() }
            ?: throw IllegalStateException("Outline connect timed out")
        result.getOrThrow()
        // Probe in the background so the sheet shows real latencies.
        launchProbeAll(ctx)
    }

    override suspend fun stop() = withContext(Dispatchers.IO) {
        val ctx = appContext ?: return@withContext
        val stopped = CompletableDeferred<Unit>()
        pendingStop = stopped
        XrayTunnelService.stop(ctx)
        // The :xray process always answers STATE_DISCONNECTED; wait briefly
        // then give up gracefully (the service is stopping itself anyway).
        withTimeoutOrNull(5_000L) { stopped.await() }
        tunnelUp = false
        pendingStop = null
    }

    override suspend fun refreshConfig() {
        // Nothing to push: every connect rebuilds the config from the policy.
    }

    override suspend fun applyPolicy(policy: GlobalVpnPolicy, restartIfNeeded: Boolean) {
        val changed = policy.dnsConfig != currentPolicy.dnsConfig ||
            policy.blockAds != currentPolicy.blockAds ||
            policy.effectiveExcludedPackages("x") != currentPolicy.effectiveExcludedPackages("x")
        currentPolicy = policy
        if (restartIfNeeded && changed && tunnelUp) {
            runCatching {
                // Reconnect with the fresh policy through the service layer.
                io.aimobix.vpn.service.AimobixVpnService.requestTunnelRecovery(
                    appContext ?: return, ID, "Outline policy changed",
                )
            }
        }
    }

    // ------------------------------------------------------------ profiles

    private suspend fun loadProfiles(context: Context, fetchRemote: Boolean): List<XrayProfile> =
        withContext(Dispatchers.IO) {
            val profiles = OutlineStore.fetchAndMerge(context, fetchRemote)
            cachedProfiles = profiles
            val selected = OutlineStore.selectedTag(context)
            cachedItems = XrayStore.toServerItems(profiles, selected, delays)
            profiles
        }

    private fun resolveTarget(profiles: List<XrayProfile>, selectedTag: String): XrayProfile? {
        if (selectedTag.isNotBlank() && selectedTag != "auto") {
            profiles.firstOrNull { it.tag == selectedTag }?.let { return it }
        }
        // Auto: fastest known-alive, else first.
        val withDelay = profiles.mapNotNull { p -> delays[p.tag]?.takeIf { it > 0 }?.let { p to it } }
        return withDelay.minByOrNull { it.second }?.first ?: profiles.firstOrNull()
    }

    private fun publishRows() {
        val ctx = appContext ?: return
        val selected = runCatching { OutlineStore.selectedTag(ctx) }.getOrDefault("auto")
        val items = XrayStore.toServerItems(cachedProfiles, selected, delays)
        cachedItems = items
        VpnStateBus.updateServerConfigs(items, selected, methodId = ID)
    }

    // ------------------------------------------------------------ probing

    override suspend fun refreshServerConfigs(
        fetchRemote: Boolean,
        protocolFilter: String,
    ): List<ServerConfigItem> = withContext(Dispatchers.IO) {
        val ctx = appContext ?: return@withContext emptyList()
        val profiles = loadProfiles(ctx, fetchRemote)
        publishRows()
        if (fetchRemote) launchProbeAll(ctx)
        cachedItems
    }

    override suspend fun testServerConfigs(protocolFilter: String) {
        val ctx = appContext ?: return
        launchProbeAll(ctx)
    }

    override suspend fun testSingleServerConfig(tag: String) {
        val ctx = appContext ?: return
        val profile = cachedProfiles.firstOrNull { it.tag == tag } ?: return
        scope.launch { probeOne(ctx, profile) }
    }

    override suspend fun selectServerConfig(tag: String, protocolFilter: String?) {
        val ctx = appContext ?: return
        OutlineStore.setSelectedTag(ctx, tag)
        publishRows()
    }

    override fun selectedServerTag(): String {
        val ctx = appContext ?: return "auto"
        return OutlineStore.selectedTag(ctx)
    }

    private var probeFingerprint: String? = null

    private fun launchProbeAll(context: Context) {
        val profiles = cachedProfiles
        if (profiles.isEmpty()) return
        // Re-refreshing the SAME list must not kill the running batch: rapid
        // re-taps cancelled every probe before it could answer, so no ping ever
        // appeared ("refresh does nothing").
        val fingerprint = profiles.joinToString("\u0001") { "${it.tag}|${it.server}:${it.serverPort}" }
        if (probeJob?.isActive == true && fingerprint == probeFingerprint) return
        probeJob?.cancel()
        probeFingerprint = fingerprint
        probeJob = scope.launch {
            val semaphore = Semaphore(4)
            val jobs = profiles.take(MAX_PROBE).map { profile ->
                launch {
                    semaphore.withPermit { probeOne(context, profile) }
                }
            }
            jobs.forEach { it.join() }
        }
    }

    private suspend fun probeOne(context: Context, profile: XrayProfile) {
        if (!isCoreBundled) return
        val deferred = CompletableDeferred<Long>()
        probeResults[profile.tag] = deferred
        val configFile = writeConfigFile(context, "probe-${profile.tag.hashCode()}", XrayConfigBuilder.buildProbeConfig(profile))
        XrayTunnelService.probe(context, configFile.absolutePath, profile.tag)
        val result = withTimeoutOrNull(PROBE_TIMEOUT_MS) { deferred.await() } ?: -1L
        probeResults.remove(profile.tag)
        delays[profile.tag] = result.toInt()
        publishRows()
        runCatching { configFile.delete() }
    }

    // ------------------------------------------------------------ config

    private fun tunnelConfig(profile: XrayProfile, dnsServers: List<String>, policy: GlobalVpnPolicy): String =
        XrayConfigBuilder.buildTunnelConfig(
            profile = profile,
            dnsServers = dnsServers,
            blockAds = policy.blockAds,
            adBlockDomainCount = 0,
        )

    private fun resolveDnsServers(policy: GlobalVpnPolicy): List<String> {
        val (mode, endpoints) = DnsConfigHelper.activeEndpoints(policy.dnsConfig)
        if (endpoints.isEmpty()) return listOf("1.1.1.1")
        return endpoints.map { ep ->
            when (mode.name) {
                "DOH" -> ep
                "DOT" -> "tcp://${ep}:853"
                else -> ep
            }
        }
    }

    private fun computeMtu(context: Context, policy: GlobalVpnPolicy): Int {
        // Xray/hev commonly runs 1400-1500; keep it simple and safe.
        return 1400
    }

    private fun writeConfigFile(context: Context, name: String, text: String): File {
        val dir = File(context.applicationContext.filesDir, "outline/configs")
        if (!dir.exists()) dir.mkdirs()
        val safe = name.replace(Regex("[^A-Za-z0-9._-]"), "_").take(80).ifBlank { "current" }
        val file = File(dir, "$safe.json")
        file.writeText(text, Charsets.UTF_8)
        return file
    }

    // ------------------------------------------------------------ state

    override fun isRunning(): Boolean = tunnelUp

    override fun currentLocation(): String = activeLocation

    companion object {
        const val ID = "outline"
        private const val MAX_PROBE = 120
        // Must outlast the core's own 12s measurement budget plus dispatch
        // overhead, or slow-but-live servers always time out as "not tested".
        private const val PROBE_TIMEOUT_MS = 16_000L
    }
}
