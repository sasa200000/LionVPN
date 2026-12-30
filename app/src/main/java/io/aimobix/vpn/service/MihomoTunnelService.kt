package io.aimobix.vpn.service

import android.content.Context
import java.io.File

/**
 * Isolated `:mihomo` process: official Mihomo (Clash.Meta) 1.19 Android ELF
 * (`libmihomo.so`), mixed listener on 20813, hev TUN bridge.
 *
 * Runs `mihomo -t -f <config>` before every connect so a bad YAML is reported
 * as an error instead of silently blackholing the device.
 */
class MihomoTunnelService : NativeCoreTunnelService() {
    override val coreTag: String = "mihomo"
    override val coreBinaryName: String = "libmihomo.so"
    override val socksPort: Int = 20813
    override fun runArgs(configPath: String, dataDir: String): List<String> =
        listOf("-d", dataDir, "-f", configPath)
    override fun notificationId(): Int = 4211
    override val broadcastStateAction: String = io.aimobix.vpn.engine.core.NativeCoreChannels.MIHOMO_STATE
    override val broadcastProbeAction: String = io.aimobix.vpn.engine.core.NativeCoreChannels.MIHOMO_PROBE

    override fun preflight(exe: File, configPath: String, dataDir: File) {
        val configHome = File(dataDir, "config").apply { mkdirs() }
        val test = ProcessBuilder(exe.absolutePath, "-d", dataDir.absolutePath, "-t", "-f", configPath)
            .directory(dataDir)
            .redirectErrorStream(true)
            .apply {
                environment()["HOME"] = dataDir.absolutePath
                environment()["XDG_CONFIG_HOME"] = configHome.absolutePath
            }
            .start()
        val output = test.inputStream.bufferedReader().use { it.readText() }
        val exit = test.waitFor()
        check(exit == 0) { "Mihomo rejected the config: ${output.take(400).trim()}" }
    }

    companion object {
        fun start(
            context: Context,
            configFile: String,
            label: String,
            mtu: Int,
            dnsServer: String,
            excludedPackages: List<String>,
        ) = startCore(context, MihomoTunnelService::class.java, configFile, label, mtu, dnsServer, excludedPackages)

        fun stop(context: Context) = stopCore(context, MihomoTunnelService::class.java)

        fun probe(context: Context, configFile: String, tag: String) =
            probeCore(context, MihomoTunnelService::class.java, configFile, tag)
    }
}
