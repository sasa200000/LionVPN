package io.aimobix.vpn.engine.core

/** Broadcast channel names per native-core method (isolated processes). */
object NativeCoreChannels {
    const val SINGBOX_STATE = "io.aimobix.vpn.singbox.STATE"
    const val SINGBOX_PROBE = "io.aimobix.vpn.singbox.PROBE_RESULT"
    const val MIHOMO_STATE = "io.aimobix.vpn.mihomo.STATE"
    const val MIHOMO_PROBE = "io.aimobix.vpn.mihomo.PROBE_RESULT"
}
