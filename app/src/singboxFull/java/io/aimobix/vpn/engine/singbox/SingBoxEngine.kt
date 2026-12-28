package io.aimobix.vpn.engine.singbox

import android.content.Context
import io.aimobix.vpn.BuildConfig
import io.aimobix.vpn.engine.core.DnsConfigHelper
import io.aimobix.vpn.engine.core.MethodCapabilities
import io.aimobix.vpn.engine.core.NativeCoreEngine
import io.aimobix.vpn.engine.xray.XrayProfile
import io.aimobix.vpn.model.GlobalVpnPolicy
import io.aimobix.vpn.model.VpnMethodDescriptor
import io.aimobix.vpn.service.SingBoxTunnelService

/** sing-box method: subscription configs through the official ELF in the isolated `:singbox` process. */
class SingBoxEngine : NativeCoreEngine(
    coreId = ID,
    coreTag = "sing-box",
    store = SingBoxStore,
    broadcastStateAction = io.aimobix.vpn.engine.core.NativeCoreChannels.SINGBOX_STATE,
    broadcastProbeAction = io.aimobix.vpn.engine.core.NativeCoreChannels.SINGBOX_PROBE,
    startCore = { ctx, configFile, label, mtu, dns, excluded ->
        SingBoxTunnelService.start(ctx, configFile, label, mtu, dns, excluded)
    },
    stopCore = { ctx -> SingBoxTunnelService.stop(ctx) },
    probeCore = { ctx, configFile, tag -> SingBoxTunnelService.probe(ctx, configFile, tag) },
) {
    override val descriptor: VpnMethodDescriptor = VpnMethodDescriptor(
        id = ID,
        nameFa = "سینگ‌باکس",
        nameEn = "sing-box",
        engineTag = "sing-box",
        supportsConfigs = true,
        supportsMethodSettings = true,
        supportsAuthWebView = false,
        isAvailable = BuildConfig.SINGBOX_CORE_BUNDLED,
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

    override val isCoreBundled: Boolean = BuildConfig.SINGBOX_CORE_BUNDLED

    override fun buildTunnelConfig(
        profile: XrayProfile,
        dnsServers: List<String>,
        policy: GlobalVpnPolicy,
    ): String = SingBoxConfigBuilder.buildConfig(profile, dnsServers, policy.blockAds)

    override fun buildProbeConfig(profile: XrayProfile): String = SingBoxConfigBuilder.buildProbeConfig(profile)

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
        const val ID = "singbox"
    }
}
