package io.aimobix.vpn.engine.windscribe

import android.content.Context
import android.net.VpnService
import io.aimobix.vpn.engine.core.MethodCapabilities
import io.aimobix.vpn.engine.core.VpnMethodEngine
import io.aimobix.vpn.model.GlobalVpnPolicy
import io.aimobix.vpn.model.ServerConfigItem
import io.aimobix.vpn.model.VpnMethodDescriptor

/**
 * Preview build of the Windscribe method — compiled only when CI has not
 * fetched app/libs/wsnet.aar. Visible, unavailable, fails fast.
 */
class WindscribeEngine : VpnMethodEngine {

    override val descriptor: VpnMethodDescriptor = VpnMethodDescriptor(
        id = ID,
        nameFa = "وینداسکرایب",
        nameEn = "Windscribe",
        engineTag = "WG",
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
        supportsAutoMtu = false,
        hasBuiltInAdFilter = false,
        isVpnTunnel = true,
        supportsCustomIpDns = false,
    )

    override val isCoreBundled: Boolean = false

    private fun unavailable(): Nothing =
        throw IllegalStateException("Windscribe core (wsnet.aar) is not bundled in this build")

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

    sealed class LoginOutcome {
        data class Success(val username: String) : LoginOutcome()
        data class CaptchaRequired(val challenge: String) : LoginOutcome()
        data class Failed(val message: String) : LoginOutcome()
    }

    @Volatile var lastCaptchaChallenge: String = ""

    suspend fun login(
        context: Context,
        username: String,
        password: String,
        twoFa: String = "",
        captchaAnswer: String = "",
    ): LoginOutcome = unavailable()

    fun logout(context: Context) = Unit

    fun isSignedIn(context: Context): Boolean = false

    companion object {
        const val ID = "windscribe"
        @Volatile var instance: WindscribeEngine? = null
    }
}
