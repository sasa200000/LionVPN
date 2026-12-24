package io.aimobix.vpn.engine.aether

/**
 * Options for one Aether run — the env-var contract of the Rust binary.
 *
 * Ported from MLM VPN's AetherOptions (same field -> AETHER_* mapping):
 *  - masque: HTTP/3 (QUIC) or HTTP/2 (TCP) masquerading as HTTPS
 *  - wg: classic WARP WireGuard (+ AetherNoize)
 *  - gool: WARP-in-WARP nested inside MASQUE
 *
 * LionVPN ships fixed sensible defaults (MASQUE/H2-auto, noize per
 * protocol) and exposes only the protocol/transport choice in Method
 * Settings; the full expert surface stays in the binary's env vars.
 */
data class AetherOptions(
    val protocol: String = "masque", // masque|wg|gool
    val scan: String = "turbo",      // turbo|...
    val ipFamily: String = "v4",
    /** MASQUE/gool carrier: h3 | h2 | auto. */
    val transport: String = "h3",
    val ech: String = "",
    val fragment: Boolean = false,
    val fragmentSize: Int? = null,
    val fragmentDelay: Int? = null,
    val validateSecs: Int? = null,
    val reconnectSecs: Int? = null,
    val noDataCheck: Boolean = false,
    val keepalive: Int = 5,
    val staleSecs: Int = 120,
    val noize: String = "",
    val quickReconnect: Boolean = true,
    val verbose: Boolean = false,
) {
    /** Translate to the env-var map the Rust binary reads (cli.rs parity). */
    fun toEnv(baseEnv: Map<String, String>, dataDir: String, socksPort: Int): Map<String, String> {
        val out = baseEnv.toMutableMap()
        out["RUST_BACKTRACE"] = "1"
        val base = if (verbose) "debug" else "info"
        out["RUST_LOG"] = "$base,aether::prober=trace"
        out["AETHER_SOCKS"] = "127.0.0.1:$socksPort"
        out["AETHER_PROTOCOL"] = protocol
        out["AETHER_SCAN"] = scan
        out["AETHER_IP"] = ipFamily
        out["AETHER_QUICK_RECONNECT"] = if (quickReconnect) "1" else "0"
        out["AETHER_CONFIG"] = "$dataDir/aether.toml"
        // MASQUE reads noize.rs (default "firewall"); WG/gool read
        // aethernoize.rs (off|light|balanced|aggressive, no "firewall").
        val resolvedNoize = when {
            noize.isNotEmpty() -> noize
            protocol == "masque" -> "firewall"
            else -> "balanced"
        }
        out["AETHER_NOIZE"] = resolvedNoize
        // gool rides MASQUE since Aether 2.3: carrier settings apply to it too.
        if (protocol == "masque" || protocol == "gool") {
            out["AETHER_MASQUE_HTTP2"] = if (transport == "h2") "1" else "0"
            if (ech.isNotEmpty()) out["AETHER_ECH"] = ech
            out["AETHER_MASQUE_H2_FRAGMENT"] = if (fragment) "1" else "0"
            if (fragment) {
                fragmentSize?.let { out["AETHER_MASQUE_H2_FRAGMENT_SIZE"] = it.toString() }
                fragmentDelay?.let { out["AETHER_MASQUE_H2_FRAGMENT_DELAY"] = it.toString() }
            }
        }
        if (protocol == "masque") {
            validateSecs?.let { out["AETHER_MASQUE_VALIDATE_SECS"] = it.toString() }
            reconnectSecs?.let { out["AETHER_MASQUE_RECONNECT_SECS"] = it.toString() }
        }
        if (noDataCheck) {
            out["AETHER_MASQUE_NO_DATA_CHECK"] = "1"
            out["AETHER_WG_NO_DATA_CHECK"] = "1"
        }
        if (protocol == "wg" || protocol == "gool") {
            out["AETHER_WG_KEEPALIVE"] = keepalive.toString()
            // The core's own ~12s stale default kills healthy idle tunnels;
            // 120s is the device-verified value (MLM field fix).
            out["AETHER_WG_STALE_SECS"] = staleSecs.toString()
        }
        return out
    }
}
