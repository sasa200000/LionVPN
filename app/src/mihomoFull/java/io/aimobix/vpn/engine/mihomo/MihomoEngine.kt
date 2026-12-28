package io.aimobix.vpn.engine.mihomo

import android.content.Context
import io.aimobix.vpn.BuildConfig
import io.aimobix.vpn.engine.core.DnsConfigHelper
import io.aimobix.vpn.engine.core.MethodCapabilities
import io.aimobix.vpn.engine.core.NativeCoreEngine
import io.aimobix.vpn.engine.xray.XrayProfile
import io.aimobix.vpn.model.GlobalVpnPolicy
import io.aimobix.vpn.model.VpnMethodDescriptor
import io.aimobix.vpn.service.MihomoTunnelService

/** Mihomo method: subscription configs through the official ELF in the isolated `:mihomo` process. */
class MihomoEngine : NativeCoreEngine(
    coreId = ID,
    coreTag = "Mihomo",
    store = MihomoStore,
    broadcastStateAction = io.aimobix.vpn.engine.core.NativeCoreChannels.MIHOMO_STATE,
    broadcastProbeAction = io.aimobix.vpn.engine.core.NativeCoreChannels.MIHOMO_PROBE,
    startCore = { ctx, configFile, label, mtu, dns, excluded ->
        MihomoTunnelService.start(ctx, configFile, label, mtu, dns, excluded)
    },
    stopCore = { ctx -> MihomoTunnelService.stop(ctx) },
    probeCore = { ctx, configFile, tag -> MihomoTunnelService.probe(ctx, configFile, tag) },
) {
    override val descriptor: VpnMethodDescriptor = VpnMethodDescriptor(
        id = ID,
        nameFa = "می‌هومو",
        nameEn = "Mihomo",
        engineTag = "Mihomo",
        supportsConfigs = true,
        supportsMethodSettings = true,
        supportsAuthWebView = false,
        isAvailable = BuildConfig.MIHOMO_CORE_BUNDLED,
        isComingSoon = false,
    )

    override val capabilities: MethodCapabilities = MethodCapabilities(
        supportsCustomAdBlockList = false,
        supportsEncryptedDns = true,
        supportsIpv6Dns = true,
        supportsSplitTunnel = true,
        supportsAutoMtu = true,
        hasBuiltInAdFilter = false,
        isVpnTunnel = true,
        supportsCustomIpDns = true,
    )

    override val isCoreBundled: Boolean = BuildConfig.MIHOMO_CORE_BUNDLED

    override val configExtension: String get() = "yaml"

    override fun buildTunnelConfig(
        profile: XrayProfile,
        dnsServers: List<String>,
        policy: GlobalVpnPolicy,
    ): String = MihomoConfigBuilder.buildConfig(profile, dnsServers, policy.blockAds)

    override fun buildProbeConfig(profile: XrayProfile): String = MihomoConfigBuilder.buildProbeConfig(profile)

    override fun resolveDnsServers(policy: GlobalVpnPolicy): List<String> {
        val (mode, endpoints) = DnsConfigHelper.activeEndpoints(policy.dnsConfig)
        if (endpoints.isEmpty()) return listOf("1.1.1.1")
        return endpoints.map { ep ->
            when (mode.name) {
                "DOT" -> "tcp://${ep}:853"
                else -> ep
            }
        }
    }

    companion object {
        const val ID = "mihomo"
    }
}
