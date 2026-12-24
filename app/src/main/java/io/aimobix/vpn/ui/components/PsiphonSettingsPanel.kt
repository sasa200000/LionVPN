package io.aimobix.vpn.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material3.Button
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.aimobix.vpn.engine.psiphon.PsiphonSettingsStore
import io.aimobix.vpn.model.AppLanguage
import io.aimobix.vpn.ui.theme.AimobixColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Psiphon method settings: optional egress region (country code). Empty =
 * fastest server. Applies on next connect (connect timeout is the core's
 * own 120s budget; Psiphon tries its protocol ladder by itself).
 */
@Composable
internal fun PsiphonSettingsPanel(language: AppLanguage, onChanged: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val fa = language == AppLanguage.FA
    var region by remember { mutableStateOf(PsiphonSettingsStore.load(context).egressRegion) }
    var message by remember { mutableStateOf("") }
    var saving by remember { mutableStateOf(false) }

    fun save() {
        saving = true
        scope.launch {
            withContext(Dispatchers.IO) {
                PsiphonSettingsStore.save(context, PsiphonSettingsStore.Settings(region))
            }
            region = PsiphonSettingsStore.load(context).egressRegion
            message = if (fa) "ذخیره شد؛ در اتصال بعدی اعمال می‌شود." else "Saved; applies on next connect."
            saving = false
            onChanged()
        }
    }

    CompositionLocalProvider(androidx.compose.material3.LocalContentColor provides AimobixColors.TextPrimary) {
        Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(
                text = if (fa) "کشور خروج (خالی = سریع‌ترین سرور)" else "Egress country (blank = fastest server)",
                fontSize = 13.sp,
                color = AimobixColors.TextPrimary,
            )
            BasicTextField(
                value = region,
                onValueChange = { region = it.filter { c -> c.isLetter() }.take(2).uppercase() },
                textStyle = TextStyle(color = AimobixColors.TextPrimary, fontSize = 14.sp),
                cursorBrush = SolidColor(AimobixColors.AmberGold),
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                decorationBox = { inner ->
                    if (region.isEmpty()) {
                        Text(
                            text = if (fa) "مثلاً DE ،NL ،US — یا خالی برای خودکار" else "e.g. DE, NL, US — or blank for auto",
                            fontSize = 12.sp,
                            color = AimobixColors.TextSecondary,
                        )
                    }
                    inner()
                },
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(enabled = !saving, onClick = { save() }) {
                    Text(if (saving) (if (fa) "در حال ذخیره…" else "Saving…") else (if (fa) "ذخیره" else "Save"))
                }
            }
            if (message.isNotBlank()) {
                Text(message, fontSize = 12.sp, color = AimobixColors.TextSecondary)
            }
        }
    }
}
