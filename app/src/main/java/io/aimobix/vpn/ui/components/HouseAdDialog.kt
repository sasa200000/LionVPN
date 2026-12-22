package io.aimobix.vpn.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.aimobix.vpn.model.AppLanguage
import io.aimobix.vpn.ui.theme.AimobixColors
import kotlinx.coroutines.delay

/**
 * Built-in "house ad": what plays until a real ad network is wired in
 * (see [SessionClock.setAdPlayer]).
 *
 * It behaves like a rewarded ad: the reward button stays locked for
 * [seconds] seconds and only then calls [onRewarded]. Closing early calls
 * [onClosed] without a reward, so the flow cannot be gamed by tapping away.
 */
@Composable
fun HouseAdDialog(
    visible: Boolean,
    language: AppLanguage,
    seconds: Int = 8,
    onRewarded: () -> Unit,
    onClosed: () -> Unit,
) {
    if (!visible) return
    val isFa = language == AppLanguage.FA
    var left by remember(visible) { mutableIntStateOf(seconds) }
    LaunchedEffect(visible) {
        while (left > 0) {
            delay(1000)
            left--
        }
    }
    Dialog(
        onDismissRequest = onClosed,
        properties = DialogProperties(dismissOnClickOutside = false, dismissOnBackPress = false),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(26.dp))
                .background(Color(0xFF0A0910))
                .border(1.dp, AimobixColors.AmberMid.copy(alpha = 0.45f), RoundedCornerShape(26.dp))
                .padding(20.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                text = if (isFa) "تبلیغ" else "Ad",
                fontSize = 10.sp,
                fontWeight = FontWeight.Bold,
                color = AimobixColors.TextSecondary,
                modifier = Modifier
                    .clip(RoundedCornerShape(percent = 50))
                    .background(Color.White.copy(alpha = 0.08f))
                    .padding(horizontal = 8.dp, vertical = 3.dp),
            )
            Box(
                modifier = Modifier
                    .size(96.dp)
                    .clip(CircleShape)
                    .background(AimobixColors.AmberMid.copy(alpha = 0.14f))
                    .border(1.4.dp, AimobixColors.AmberMid.copy(alpha = 0.5f), CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                Text(text = "🦁", fontSize = 46.sp)
            }
            Text(
                text = "LionVPN",
                fontSize = 18.sp,
                fontWeight = FontWeight.Bold,
                color = AimobixColors.AmberGold,
            )
            Text(
                text = if (isFa)
                    "اتصال پرسرعت، سرورهای مختلف، رقص نور و صدای اتصال دلخواه."
                else
                    "Fast tunnels, many servers, light-dance UI and pick-your-own chimes.",
                fontSize = 12.sp,
                lineHeight = 18.sp,
                color = AimobixColors.TextSecondary,
                textAlign = TextAlign.Center,
            )
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(44.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(
                        if (left > 0) AimobixColors.AmberMid.copy(alpha = 0.30f) else AimobixColors.AmberMid
                    )
                    .clickable(enabled = left == 0, onClick = onRewarded),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = if (left > 0)
                        (if (isFa) "دریافت جایزه پس از ${left} ثانیه" else "Reward in ${left}s")
                    else
                        (if (isFa) "دریافت ${SessionClock.AD_REWARD_MINUTES} دقیقه زمان" else "Claim ${SessionClock.AD_REWARD_MINUTES} min"),
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold,
                    color = Color.Black,
                )
            }
            Text(
                text = if (isFa) "بستن (بدون جایزه)" else "Close (no reward)",
                fontSize = 11.sp,
                color = AimobixColors.TextSecondary,
                modifier = Modifier.clickable(onClick = onClosed),
            )
        }
    }
}
