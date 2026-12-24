package io.aimobix.vpn.engine.psiphon

import android.content.Context
import android.net.VpnService
import io.aimobix.vpn.engine.core.MethodCapabilities
import io.aimobix.vpn.engine.core.VpnMethodEngine
import io.aimobix.vpn.model.GlobalVpnPolicy
import io.aimobix.vpn.model.ServerConfigItem
import io.aimobix.vpn.model.VpnMethodDescriptor

/**
 * Preview build of the Psiphon method — compiled only when CI has not
 * fetched/shaded app/libs/ca.psiphon-shaded.aar. Visible in the catalog,
 * unavailable, fails fast. Mirrors the Mozilla/Xray preview stubs.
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
        isAvailable = false,
        isComingSoon = false,
    )

    override val capabilities: MethodCapabilities = MethodCapabilities(
        supportsCustomAdBlockList = false,
        supportsEncryptedDns = false,
        supportsIpv6Dns = false,
        supportsSplitTunnel = true,
        supportsAutoMtu = false,
        hasBuiltInAdFilter = false,
        isVpnTunnel = true,
        supportsCustomIpDns = false,
    )

    override val isCoreBundled: Boolean = false

    private fun unavailable(): Nothing =
        throw IllegalStateException("Psiphon core (ca.psiphon.aar) is not bundled in this build")

    override suspend fun warmUp(context: Context) = Unit

    override suspend fun refreshConfig() = Unit

    override suspend fun start(
        vpnService: VpnService,
        createBuilder: () -> VpnService.Builder,
        policy: GlobalVpnPolicy,
    ) = unavailable()

    override suspend fun stop() = Unit

    override suspend fun refreshServerConfigs(
        fetchRemote: Boolean,
        protocolFilter: String,
    ): List<ServerConfigItem> = emptyList()

    override suspend fun testServerConfigs(protocolFilter: String) = Unit

    override suspend fun testSingleServerConfig(tag: String) = Unit

    override suspend fun selectServerConfig(tag: String, protocolFilter: String?) = Unit

    override fun isRunning(): Boolean = false

    override fun currentLocation(): String = ""

    companion object {
        const val ID = "psiphon"
    }
}
