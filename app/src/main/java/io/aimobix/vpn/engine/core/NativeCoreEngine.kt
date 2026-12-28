package io.aimobix.vpn.engine.core

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.VpnService
import androidx.core.content.ContextCompat
import io.aimobix.vpn.engine.xray.XrayProfile
import io.aimobix.vpn.model.GlobalVpnPolicy
import io.aimobix.vpn.model.LogCategory
import io.aimobix.vpn.model.ServerConfigItem
import io.aimobix.vpn.service.AppLog
import io.aimobix.vpn.service.ConnectTrace
import io.aimobix.vpn.service.VpnStateBus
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
 * Shared conductor for the native-binary config engines (sing-box, Mihomo).
 *
 * Mirrors [io.aimobix.vpn.engine.xray.XrayEngine]: the engine lives in the
 * MAIN process and only conducts — subscription store, config file building,
 * latency probing and VpnStateBus publishing. The ELF, TUN fd and hev bridge
 * all live in the isolated `:singbox` / `:mihomo` service.
 */
abstract class NativeCoreEngine(
    protected val coreId: String,
    protected val coreTag: String,
    protected val store: NativeCoreStore,
    protected val broadcastStateAction: String,
    protected val broadcastProbeAction: String,
    protected val startCore: (Context, String, String, Int, String, List<String>) -> Unit,
    protected val stopCore: (Context) -> Unit,
    protected val probeCore: (Context, String, String) -> Unit,
) : VpnMethodEngine {

    protected val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    @Volatile protected var appContext: Context? = null
    @Volatile protected var currentPolicy: GlobalVpnPolicy = GlobalVpnPolicy()
    @Volatile protected var tunnelUp: Boolean = false
    @Volatile protected var activeLocation: String = ""
    @Volatile protected var receiverRegistered: Boolean = false
    @Volatile protected var pendingConnect: CompletableDeferred<Result<String>>? = null
    @Volatile protected var pendingStop: CompletableDeferred<Unit>? = null

    protected var probeJob: Job? = null
    protected val delays = ConcurrentHashMap<String, Int>()
    @Volatile protected var cachedProfiles: List<XrayProfile> = emptyList()
    @Volatile protected var cachedItems: List<ServerConfigItem> = emptyList()
    protected val probeResults = ConcurrentHashMap<String, CompletableDeferred<Long>>()

    /** Builds the tunnel config text for one selected profile. */
    protected abstract fun buildTunnelConfig(profile: XrayProfile, dnsServers: List<String>, policy: GlobalVpnPolicy): String

    /** Builds a single-profile probe config text. */
    protected abstract fun buildProbeConfig(profile: XrayProfile): String

    /** DNS endpoints from the global policy ("" list => core default). */
    protected abstract fun resolveDnsServers(policy: GlobalVpnPolicy): List<String>

    /** Config file extension: sing-box reads JSON, Mihomo reads YAML. */
    protected open val configExtension: String get() = "json"

    private val stateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                broadcastStateAction -> {
                    val state = intent.getStringExtra(EXTRA_STATE).orEmpty()
                    val location = intent.getStringExtra(EXTRA_LOCATION).orEmpty()
                    val detail = intent.getStringExtra(EXTRA_DETAIL).orEmpty()
                    val error = intent.getStringExtra(EXTRA_ERROR).orEmpty()
                    when (state) {
                        STATE_CONNECTING -> {
                            if (location.isNotBlank()) activeLocation = location
                            if (detail.isNotBlank()) VpnStateBus.updateDetail(detail)
                        }
                        STATE_CONNECTED -> {
                            tunnelUp = true
                            if (location.isNotBlank()) {
                                activeLocation = location
                                VpnStateBus.updateLocation(location)
                            }
                            if (detail.isNotBlank()) VpnStateBus.updateDetail(detail)
                            pendingConnect?.complete(Result.success(location))
                            AppLog.info(LogCategory.NET, "$coreTag tunnel UP ($detail)")
                        }
                        STATE_ERROR -> {
                            val msg = error.ifBlank { "$coreTag tunnel error" }
                            AppLog.error(LogCategory.NET, "$coreTag tunnel error: $msg")
                            tunnelUp = false
                            val pending = pendingConnect
                            if (pending != null && !pending.isCompleted) {
                                pending.complete(Result.failure(IllegalStateException(msg)))
                            } else {
                                VpnStateBus.setError(msg)
                            }
                        }
                        STATE_DISCONNECTED -> {
                            val wasUp = tunnelUp
                            tunnelUp = false
                            pendingStop?.complete(Unit)
                            val pending = pendingConnect
                            if (pending != null && !pending.isCompleted) {
                                pending.complete(Result.failure(IllegalStateException("$coreTag tunnel stopped")))
                            } else if (wasUp) {
                                VpnStateBus.setDisconnected()
                            }
                        }
                        STATE_LOG -> if (detail.isNotBlank()) AppLog.info(LogCategory.NET, detail)
                    }
                }
                broadcastProbeAction -> {
                    val tag = intent.getStringExtra(EXTRA_TAG).orEmpty()
                    val delayMs = intent.getLongExtra(EXTRA_DELAY_MS, -1L)
                    if (tag.isNotBlank()) {
                        delays[tag] = delayMs.toInt()
                        probeResults[tag]?.complete(delayMs)
                        publishRows()
                    }
                }
            }
        }
    }

    protected fun ensureReceiver(context: Context) {
        if (receiverRegistered) return
        synchronized(this) {
            if (receiverRegistered) return
            val filter = IntentFilter().apply {
                addAction(broadcastStateAction)
                addAction(broadcastProbeAction)
            }
            ContextCompat.registerReceiver(
                context.applicationContext, stateReceiver, filter, ContextCompat.RECEIVER_EXPORTED,
            )
            receiverRegistered = true
        }
    }

    override suspend fun warmUp(context: Context) {
        val ctx = context.applicationContext
        appContext = ctx
        ensureReceiver(ctx)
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
        check(isCoreBundled) { "$coreTag core is not bundled in this build" }

        var profiles = loadProfiles(ctx, fetchRemote = false)
        if (profiles.isEmpty()) profiles = loadProfiles(ctx, fetchRemote = true)
        check(profiles.isNotEmpty()) { "No $coreTag configs available — refresh subscriptions or add a link" }
        val selected = store.selectedTag(ctx)
        val target = resolveTarget(profiles, selected)
            ?: throw IllegalStateException("No usable $coreTag config selected")

        val dnsServers = resolveDnsServers(policy)
        val configText = buildTunnelConfig(target, dnsServers, policy)
        val configFile = writeConfigFile(ctx, target.tag, configText, extension = configExtension)
        val mtu = 1400
        val dnsForTun = dnsServers.firstOrNull { !it.startsWith("http") && it.contains('.') } ?: "1.1.1.1"
        val excluded = policy.effectiveExcludedPackages(ctx.packageName).toList()
        val label = target.remarks.ifBlank { "${target.server}:${target.serverPort}" }

        AppLog.info(
            LogCategory.NET,
            "$coreTag connect: ${target.protocol} ${target.server}:${target.serverPort} mtu=$mtu dns=$dnsForTun",
        )
        ConnectTrace.record("$coreTag connect ${target.tag}")

        val deferred = CompletableDeferred<Result<String>>()
        pendingConnect = deferred
        VpnStateBus.updateDetail("$coreTag · $label …")
        startCore(ctx, configFile.absolutePath, label, mtu, dnsForTun, excluded)
        val result = withTimeoutOrNull(90_000L) { deferred.await() }
            ?: throw IllegalStateException("$coreTag connect timed out")
        pendingConnect = null
        result.getOrThrow()
        launchProbeAll(ctx)
    }

    override suspend fun stop() = withContext(Dispatchers.IO) {
        val ctx = appContext ?: return@withContext
        val stopped = CompletableDeferred<Unit>()
        pendingStop = stopped
        stopCore(ctx)
        withTimeoutOrNull(5_000L) { stopped.await() }
        pendingStop = null
        tunnelUp = false
    }

    override suspend fun refreshConfig() = Unit

    override suspend fun applyPolicy(policy: GlobalVpnPolicy, restartIfNeeded: Boolean) {
        val changed = policy.dnsConfig != currentPolicy.dnsConfig ||
            policy.blockAds != currentPolicy.blockAds ||
            policy.effectiveExcludedPackages("x") != currentPolicy.effectiveExcludedPackages("x")
        currentPolicy = policy
        if (restartIfNeeded && changed && tunnelUp) {
            runCatching {
                io.aimobix.vpn.service.AimobixVpnService.requestTunnelRecovery(
                    appContext ?: return@runCatching, coreId, "$coreTag policy changed",
                )
            }
        }
    }

    // ------------------------------------------------------------ profiles

    protected suspend fun loadProfiles(context: Context, fetchRemote: Boolean): List<XrayProfile> =
        withContext(Dispatchers.IO) {
            val profiles = store.fetchAndMerge(context, fetchRemote)
            cachedProfiles = profiles
            cachedItems = store.toServerItems(profiles, store.selectedTag(context), delays)
            profiles
        }

    protected fun resolveTarget(profiles: List<XrayProfile>, selectedTag: String): XrayProfile? {
        if (selectedTag.isNotBlank() && selectedTag != "auto") {
            profiles.firstOrNull { it.tag == selectedTag }?.let { return it }
        }
        val withDelay = profiles.mapNotNull { p -> delays[p.tag]?.takeIf { it > 0 }?.let { p to it } }
        return withDelay.minByOrNull { it.second }?.first ?: profiles.firstOrNull()
    }

    protected fun publishRows() {
        val ctx = appContext ?: return
        val selected = runCatching { store.selectedTag(ctx) }.getOrDefault("auto")
        val items = store.toServerItems(cachedProfiles, selected, delays)
        cachedItems = items
        VpnStateBus.updateServerConfigs(items, selected, methodId = coreId)
    }

    // ------------------------------------------------------------ probing

    override suspend fun refreshServerConfigs(
        fetchRemote: Boolean,
        protocolFilter: String,
    ): List<ServerConfigItem> = withContext(Dispatchers.IO) {
        val ctx = appContext ?: return@withContext emptyList()
        loadProfiles(ctx, fetchRemote)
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
        store.setSelectedTag(ctx, tag)
        publishRows()
    }

    override fun selectedServerTag(): String {
        val ctx = appContext ?: return "auto"
        return store.selectedTag(ctx)
    }

    protected fun launchProbeAll(context: Context) {
        probeJob?.cancel()
        probeJob = scope.launch {
            val profiles = cachedProfiles
            if (profiles.isEmpty()) return@launch
            val semaphore = Semaphore(4)
            val jobs = profiles.take(MAX_PROBE).map { profile ->
                launch { semaphore.withPermit { probeOne(context, profile) } }
            }
            jobs.forEach { it.join() }
        }
    }

    protected suspend fun probeOne(context: Context, profile: XrayProfile) {
        if (!isCoreBundled) return
        val deferred = CompletableDeferred<Long>()
        probeResults[profile.tag] = deferred
        val configFile = writeConfigFile(
            context, "probe-${profile.tag.hashCode()}", buildProbeConfig(profile), "probe",
            extension = configExtension,
        )
        probeCore(context, configFile.absolutePath, profile.tag)
        val result = withTimeoutOrNull(PROBE_TIMEOUT_MS) { deferred.await() } ?: -1L
        probeResults.remove(profile.tag)
        delays[profile.tag] = result.toInt()
        publishRows()
        runCatching { configFile.delete() }
    }

    // ------------------------------------------------------------ config files

    protected fun writeConfigFile(
        context: Context,
        name: String,
        text: String,
        subdir: String = "configs",
        extension: String = "json",
    ): File {
        val dir = File(context.applicationContext.filesDir, "$coreId/$subdir")
        if (!dir.exists()) dir.mkdirs()
        val safe = name.replace(Regex("[^A-Za-z0-9._-]"), "_").take(80).ifBlank { "current" }
        val file = File(dir, "$safe.$extension")
        file.writeText(text, Charsets.UTF_8)
        return file
    }

    // ------------------------------------------------------------ state

    override fun isRunning(): Boolean = tunnelUp

    override fun currentLocation(): String = activeLocation

    companion object {
        const val EXTRA_STATE = "state"
        const val EXTRA_LOCATION = "location"
        const val EXTRA_DETAIL = "detail"
        const val EXTRA_ERROR = "error"
        const val EXTRA_TAG = "tag"
        const val EXTRA_DELAY_MS = "delay_ms"

        const val STATE_CONNECTING = "connecting"
        const val STATE_CONNECTED = "connected"
        const val STATE_ERROR = "error"
        const val STATE_DISCONNECTED = "disconnected"
        const val STATE_LOG = "log"

        protected const val MAX_PROBE = 60
        protected const val PROBE_TIMEOUT_MS = 25_000L
    }
}
