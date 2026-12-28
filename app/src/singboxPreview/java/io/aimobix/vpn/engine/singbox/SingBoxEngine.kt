package io.aimobix.vpn.engine.singbox

import android.content.Context
import android.net.VpnService
import io.aimobix.vpn.engine.core.MethodCapabilities
import io.aimobix.vpn.engine.core.VpnMethodEngine
import io.aimobix.vpn.model.GlobalVpnPolicy
import io.aimobix.vpn.model.ServerConfigItem
import io.aimobix.vpn.model.VpnMethodDescriptor

/**
 * Preview build of sing-box — compiled when CI has not staged the ELF into
 * jniLibs. The descriptor stays in the catalog (method visible) but reports
 * isAvailable = false and every entry fails fast. Mirrors the Xray preview.
 */
class SingBoxEngine : VpnMethodEngine {

    override val descriptor: VpnMethodDescriptor = VpnMethodDescriptor(
        id = ID,
        nameFa = "سینگ‌باکس",
        nameEn = "sing-box",
        engineTag = "sing-box",
        supportsConfigs = true,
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
        supportsAutoMtu = true,
        hasBuiltInAdFilter = false,
        isVpnTunnel = true,
        supportsCustomIpDns = true,
    )

    override val isCoreBundled: Boolean = false

    private fun unavailable(): Nothing =
        throw IllegalStateException("sing-box core (libsingbox.so) is not bundled in this build")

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

    override fun selectedServerTag(): String = "auto"

    override fun isRunning(): Boolean = false

    override fun currentLocation(): String = ""

    companion object {
        const val ID = "singbox"
    }
}
