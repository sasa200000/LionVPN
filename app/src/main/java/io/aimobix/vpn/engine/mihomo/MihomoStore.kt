package io.aimobix.vpn.engine.mihomo

import io.aimobix.vpn.engine.core.NativeCoreStore

/** Per-engine subscription store for Mihomo (own selected tag + cache). */
object MihomoStore : NativeCoreStore("mihomo", "mihomo") {
    const val ID = "mihomo"
}
