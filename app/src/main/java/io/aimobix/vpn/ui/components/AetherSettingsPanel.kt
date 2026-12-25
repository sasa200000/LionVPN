package io.aimobix.vpn.ui.components

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.aimobix.vpn.engine.aether.AetherSettingsStore
import io.aimobix.vpn.model.AppLanguage
import io.aimobix.vpn.ui.theme.AimobixColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Aether method settings: protocol (MASQUE / WireGuard / WARP-in-WARP) and
 * MASQUE carrier (HTTP/3 / HTTP/2 / auto). Applies on next connect.
 */
@Composable
internal fun AetherSettingsPanel(language: AppLanguage, onChanged: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val fa = language == AppLanguage.FA
    var protocol by remember { mutableStateOf(AetherSettingsStore.load(context).protocol) }
    var transport by remember { mutableStateOf(AetherSettingsStore.load(context).transport) }
    var message by remember { mutableStateOf("") }

    fun save(p: String, t: String) {
        protocol = p
        transport = t
        scope.launch {
            withContext(Dispatchers.IO) {
                AetherSettingsStore.save(context, AetherSettingsStore.Settings(p, t))
            }
            message = if (fa) "در اتصال بعدی اعمال می‌شود." else "Applies on next connect."
            onChanged()
        }
    }

    fun protocolLabel(p: String): String = when (p) {
        "masque" -> "MASQUE"
        "wg" -> if (fa) "WireGuard (وارپ)" else "WireGuard (WARP)"
        "gool" -> if (fa) "وارپ در وارپ" else "WARP-in-WARP"
        else -> p
    }

    fun transportLabel(t: String): String = when (t) {
        "h3" -> "HTTP/3"
        "h2" -> "HTTP/2"
        "auto" -> if (fa) "خودکار" else "Auto"
        else -> t
    }

    CompositionLocalProvider(androidx.compose.material3.LocalContentColor provides AimobixColors.TextPrimary) {
        Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(
                text = if (fa) "پروتکل" else "Protocol",
                fontSize = 13.sp,
                color = AimobixColors.TextPrimary,
            )
            Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState())) {
                AetherSettingsStore.PROTOCOLS.forEach { p ->
                    FilterChip(
                        selected = protocol == p,
                        onClick = { save(p, transport) },
                        label = { Text(protocolLabel(p), fontSize = 11.sp) },
                        modifier = Modifier.padding(end = 5.dp),
                    )
                }
            }
            if (protocol == "masque" || protocol == "gool") {
                Text(
                    text = if (fa) "حامل MASQUE" else "MASQUE carrier",
                    fontSize = 13.sp,
                    color = AimobixColors.TextPrimary,
                )
                Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState())) {
                    AetherSettingsStore.TRANSPORTS.forEach { t ->
                        FilterChip(
                            selected = transport == t,
                            onClick = { save(protocol, t) },
                            label = { Text(transportLabel(t), fontSize = 11.sp) },
                            modifier = Modifier.padding(end = 5.dp),
                        )
                    }
                }
            }
            if (message.isNotBlank()) {
                Text(message, fontSize = 12.sp, color = AimobixColors.TextSecondary)
            }
        }
    }
}
