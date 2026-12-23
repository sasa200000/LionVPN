package io.aimobix.vpn.engine.core

import java.util.Locale

/**
 * Best-effort country flag for a free-form location string ("Berlin, Germany",
 * "🇸🇬 Singapore", "NL-FREE#12", …).
 *
 * Engines publish the location as a human-readable label, not an ISO code, so
 * the flag is recovered from the text: an already-present flag emoji wins,
 * otherwise the longest country name found in the string (localized names from
 * [Locale] are matched in English, Persian and Russian), and a bare two-letter
 * code is the last resort. Returns 🌐 when nothing matches.
 */
object CountryFlags {

    private val byName: Map<String, String> by lazy {
        val out = LinkedHashMap<String, String>()
        for (code in Locale.getISOCountries()) {
            for (locale in listOf(Locale("", code), Locale("fa", code), Locale("ru", code))) {
                val name = runCatching { locale.getDisplayCountry(locale) }.getOrNull()
                    ?.trim()?.lowercase(Locale.ROOT).orEmpty()
                // Skip placeholder names ("Unknown") and very short ones that would
                // match everywhere ("IN", "US" are fine as words but "in" is not).
                if (name.length >= 4 && name != "unknown" && name != "region") out.putIfAbsent(name, code)
            }
        }
        out
    }

    fun flagFor(rawText: String?): String {
        val text = rawText?.trim().orEmpty()
        if (text.isEmpty()) return "🌐"

        // 1) The string already carries a flag emoji (regional indicator pair).
        val cps = text.codePoints().toArray()
        if (cps.size >= 2 && cps[0] in 0x1F1E6..0x1F1FF && cps[1] in 0x1F1E6..0x1F1FF) {
            return String(Character.toChars(cps[0])) + String(Character.toChars(cps[1]))
        }

        // 2) Longest country name contained in the text ("Berlin, Germany" -> Germany).
        val lower = text.lowercase(Locale.ROOT)
        val hit = byName.keys
            .filter { lower.contains(it) }
            .maxByOrNull { it.length }
        if (hit != null) return SpeedConfigProfile.countryFlagEmoji(byName[hit])

        // 3) A bare ISO-looking code such as "NL-FREE#12" or "SG · Singapore".
        val code = Regex("(^|[^A-Za-z])([A-Za-z]{2})([^A-Za-z]|$)").find(text)
            ?.groupValues?.get(2)
        return if (code != null) SpeedConfigProfile.countryFlagEmoji(code) else "🌐"
    }
}
