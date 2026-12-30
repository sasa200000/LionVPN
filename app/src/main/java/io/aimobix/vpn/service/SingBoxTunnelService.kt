package io.aimobix.vpn.service

import android.content.Context

/**
 * Isolated `:singbox` process: official sing-box 1.14 Android ELF
 * (`libsingbox.so`), mixed listener on 20812, hev TUN bridge.
 */
class SingBoxTunnelService : NativeCoreTunnelService() {
    override val coreTag: String = "singbox"
    override val coreBinaryName: String = "libsingbox.so"
    override val socksPort: Int = 20812
    override fun runArgs(configPath: String, dataDir: String): List<String> =
        listOf("run", "-D", dataDir, "-c", configPath)
    override fun notificationId(): Int = 4210
    override val broadcastStateAction: String = io.aimobix.vpn.engine.core.NativeCoreChannels.SINGBOX_STATE
    override val broadcastProbeAction: String = io.aimobix.vpn.engine.core.NativeCoreChannels.SINGBOX_PROBE

    companion object {
        fun start(
            context: Context,
            configFile: String,
            label: String,
            mtu: Int,
            dnsServer: String,
            excludedPackages: List<String>,
        ) = startCore(context, SingBoxTunnelService::class.java, configFile, label, mtu, dnsServer, excludedPackages)

        fun stop(context: Context) = stopCore(context, SingBoxTunnelService::class.java)

        fun probe(context: Context, configFile: String, tag: String) =
            probeCore(context, SingBoxTunnelService::class.java, configFile, tag)
    }
}
