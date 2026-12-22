package io.aimobix.vpn.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import io.aimobix.vpn.model.AppLanguage
import io.aimobix.vpn.ui.theme.AimobixColors

/**
 * "Time is up" sheet: shows how long the tunnel has been up, offers a
 * rewarded ad that adds more minutes, and displays the remaining time.
 *
 * Deliberately does not start any ad by itself - the person taps, or the
 * dialog is dismissed and the tunnel is disconnected.
 */
@Composable
fun TimeUpDialog(
    visible: Boolean,
    language: AppLanguage,
    remainingMs: Long,
    adPlaying: Boolean,
    adError: String,
    onWatchAd: () -> Unit,
    onDismiss: () -> Unit,
) {
    if (!visible) return
    val isFa = language == AppLanguage.FA
    Dialog(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(26.dp))
                .background(Color(0xFF0B0A10))
                .border(1.dp, AimobixColors.AmberMid.copy(alpha = 0.45f), RoundedCornerShape(26.dp))
                .padding(20.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(64.dp)
                    .clip(CircleShape)
                    .background(AimobixColors.AmberMid.copy(alpha = 0.16f))
                    .border(1.2.dp, AimobixColors.AmberMid.copy(alpha = 0.55f), CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                Text(text = "⏱", fontSize = 26.sp)
            }
            Text(
                text = if (isFa) "زمان اتصال تمام شد" else "Connection time is up",
                fontSize = 16.sp,
                fontWeight = FontWeight.Bold,
                color = AimobixColors.TextPrimary,
                textAlign = TextAlign.Center,
            )
            Text(
                text = if (isFa)
                    "برای ادامهٔ اتصال یک تبلیغ ببین و ${SessionClock.AD_REWARD_MINUTES} دقیقه زمان بگیر."
                else
                    "Watch one ad to add ${SessionClock.AD_REWARD_MINUTES} more minutes.",
                fontSize = 12.sp,
                lineHeight = 18.sp,
                color = AimobixColors.TextSecondary,
                textAlign = TextAlign.Center,
            )
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(Color.White.copy(alpha = 0.05f))
                    .padding(horizontal = 12.dp, vertical = 9.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = if (isFa) "زمان باقی‌مانده" else "Time left",
                    fontSize = 11.5.sp,
                    color = AimobixColors.TextSecondary,
                )
                Text(
                    text = SessionClock.format(remainingMs),
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold,
                    color = if (remainingMs > 0) AimobixColors.ConnectedGreen else AimobixColors.ErrorRed,
                )
            }
            Text(
                text = if (isFa)
                    "هر تبلیغی که ببینی ${SessionClock.AD_REWARD_MINUTES} دقیقه به زمانت اضافه می‌کند."
                else
                    "Every ad you watch adds ${SessionClock.AD_REWARD_MINUTES} minutes.",
                fontSize = 10.5.sp,
                color = AimobixColors.TextSecondary,
                textAlign = TextAlign.Center,
            )
            if (adError.isNotBlank()) {
                Text(
                    text = adError,
                    fontSize = 11.sp,
                    color = AimobixColors.ErrorRed,
                    textAlign = TextAlign.Center,
                )
            }
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(44.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(if (adPlaying) AimobixColors.AmberMid.copy(alpha = 0.35f) else AimobixColors.AmberMid)
                    .clickable(enabled = !adPlaying, onClick = onWatchAd),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = when {
                        adPlaying -> if (isFa) "در حال پخش تبلیغ…" else "Playing ad…"
                        else -> if (isFa) "دیدن تبلیغ و +${SessionClock.AD_REWARD_MINUTES} دقیقه" else "Watch ad · +${SessionClock.AD_REWARD_MINUTES} min"
                    },
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold,
                    color = Color.Black,
                )
            }
            Spacer(modifier = Modifier.width(1.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(40.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .border(0.9.dp, Color.White.copy(alpha = 0.16f), RoundedCornerShape(14.dp))
                    .clickable(onClick = onDismiss),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = if (isFa) "قطع اتصال" else "Disconnect",
                    fontSize = 12.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = AimobixColors.TextSecondary,
                )
            }
        }
    }
}
