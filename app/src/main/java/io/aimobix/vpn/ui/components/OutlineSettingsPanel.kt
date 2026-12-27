package io.aimobix.vpn.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.aimobix.vpn.engine.outline.OutlineStore
import io.aimobix.vpn.engine.xray.XrayLinkParser
import io.aimobix.vpn.model.AppLanguage
import io.aimobix.vpn.ui.theme.AimobixColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Outline method settings: pasted `ss://` access keys (stored locally and
 * always listed first) plus an explicit refresh. Everything here is real:
 * keys are parsed immediately and bad lines are reported by count.
 */
@Composable
internal fun OutlineSettingsPanel(language: AppLanguage, onChanged: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val fa = language == AppLanguage.FA
    var keysText by remember { mutableStateOf(OutlineStore.userKeys(context).joinToString("\n")) }
    var message by remember { mutableStateOf("") }
    var saving by remember { mutableStateOf(false) }

    fun saveKeys() {
        saving = true
        scope.launch {
            val parsed = withContext(Dispatchers.IO) {
                val lines = keysText.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()
                val valid = lines.filter {
                    XrayLinkParser.parse(it)?.protocol == "shadowsocks"
                }
                OutlineStore.setUserKeys(context, valid)
                valid.size to (lines.size - valid.size)
            }
            keysText = OutlineStore.userKeys(context).joinToString("\n")
            message = if (parsed.second > 0) {
                if (fa) "${parsed.first} کلید معتبر ذخیره شد، ${parsed.second} خط ناشناخته حذف شد."
                else "Saved ${parsed.first} valid key(s); ${parsed.second} unknown line(s) dropped."
            } else if (fa) {
                if (parsed.first > 0) "${parsed.first} کلید ذخیره شد." else "همهٔ کلیدها حذف شدند."
            } else {
                if (parsed.first > 0) "Saved ${parsed.first} key(s)." else "All keys cleared."
            }
            saving = false
            onChanged()
        }
    }

    CompositionLocalProvider(androidx.compose.material3.LocalContentColor provides AimobixColors.TextPrimary) {
        Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(
                text = if (fa) "کلیدهای Outline خودت (ss://)" else "Your Outline access keys (ss://)",
                fontSize = 13.sp,
                color = AimobixColors.TextPrimary,
            )
            Box(
                Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(Color.White.copy(alpha = 0.05f))
                    .border(0.8.dp, Color.White.copy(alpha = 0.12f), RoundedCornerShape(14.dp))
                    .padding(12.dp),
            ) {
                BasicTextField(
                    value = keysText,
                    onValueChange = { keysText = it },
                    textStyle = TextStyle(color = AimobixColors.TextPrimary, fontSize = 12.sp),
                    cursorBrush = SolidColor(AimobixColors.AmberGold),
                    modifier = Modifier.fillMaxWidth(),
                    maxLines = 6,
                    decorationBox = { inner ->
                        if (keysText.isEmpty()) {
                            Text(
                                text = if (fa) "هر خط یک کلید ss://…" else "One ss:// key per line…",
                                fontSize = 12.sp,
                                color = AimobixColors.TextSecondary,
                            )
                        }
                        inner()
                    },
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(enabled = !saving, onClick = { saveKeys() }) {
                    Text(if (saving) (if (fa) "در حال ذخیره…" else "Saving…") else (if (fa) "ذخیره کلیدها" else "Save keys"))
                }
                Button(enabled = !saving, onClick = {
                    // Refresh applies on next connect / configs refresh.
                    saveKeys()
                    message = if (fa) "کلیدها ذخیره شدند؛ در اتصال بعدی اعمال می‌شوند." else "Keys saved; they apply on next connect."
                }) {
                    Text(if (fa) "اعمال در اتصال بعدی" else "Apply on next connect")
                }
            }
            if (message.isNotBlank()) {
                Text(message, fontSize = 12.sp, color = AimobixColors.TextSecondary)
            }
            Text(
                text = if (fa) "منابع رایگان داخلی: ShadowsocksAggregator، OpenRay و barry-far. کلیدهای تو اول لیست می‌آیند."
                else "Built-in free feeds: ShadowsocksAggregator, OpenRay and barry-far. Your keys come first.",
                fontSize = 11.sp,
                color = AimobixColors.TextSecondary,
            )
        }
    }
}
