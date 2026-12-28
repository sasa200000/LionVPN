package io.aimobix.vpn.engine.mihomo

import org.json.JSONObject

/**
 * Structural check for a generated Mihomo config, runnable on the plain JVM
 * (no Android, no YAML dependency): every root key starts at column 0 and the
 * required sections must be present with at least one proxy entry.
 */
object MihomoConfigValidator {

    fun sections(raw: String): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        var current = ""
        val body = StringBuilder()
        for (line in raw.lineSequence()) {
            if (line.isBlank() || line.trimStart().startsWith("#")) continue
            if (!line.first().isWhitespace()) {
                if (current.isNotEmpty()) out[current] = body.toString()
                current = line.substringBefore(':').trim()
                body.setLength(0)
                body.append(line).append('\n')
            } else if (current.isNotEmpty()) {
                body.append(line).append('\n')
            }
        }
        if (current.isNotEmpty()) out[current] = body.toString()
        return out
    }

    fun parse(raw: String): Map<String, String> {
        val sections = sections(raw)
        require(sections.containsKey("mixed-port")) { "mihomo mixed-port missing" }
        require(sections.containsKey("proxies") && sections["proxies"]!!.contains("- ")) {
            "mihomo proxies missing"
        }
        require(sections.containsKey("proxy-groups")) { "mihomo proxy-groups missing" }
        require(sections.containsKey("rules")) { "mihomo rules missing" }
        return sections
    }

    /** Parses the single proxy line, which is emitted as a YAML flow mapping. */
    fun proxyOf(raw: String): JSONObject {
        val section = parse(raw)["proxies"] ?: throw IllegalArgumentException("mihomo proxies missing")
        val line = section.lineSequence().firstOrNull { it.trimStart().startsWith("- ") }
            ?: throw IllegalArgumentException("mihomo proxy entry missing")
        return JSONObject(line.trimStart().removePrefix("- ").trim())
    }
}
