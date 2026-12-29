package io.aimobix.vpn.engine.singbox

import io.aimobix.vpn.engine.core.NativeCoreStore

/** Per-engine subscription store for sing-box (own selected tag + cache). */
object SingBoxStore : NativeCoreStore("singbox", "sing-box") {
    const val ID = "singbox"
}
