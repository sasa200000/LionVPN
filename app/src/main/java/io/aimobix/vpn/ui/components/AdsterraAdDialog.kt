package io.aimobix.vpn.ui.components

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.aimobix.vpn.model.AppLanguage
import io.aimobix.vpn.ui.theme.AimobixColors
import kotlinx.coroutines.delay

/**
 * Rewarded ad from Adsterra, shown in a full-screen WebView.
 *
 * The reward button unlocks [seconds] after the ad page finished loading, so
 * tapping the ad (which navigates inside the same WebView) cannot be confused
 * with watching it. Closing early calls [onClosed] without a reward.
 */
@Composable
fun AdsterraAdDialog(
    visible: Boolean,
    adUrl: String,
    language: AppLanguage,
    seconds: Int = 10,
    onRewarded: () -> Unit,
    onClosed: () -> Unit,
    onFailed: (String) -> Unit,
) {
    if (!visible) return
    val isFa = language == AppLanguage.FA
    var loaded by remember(visible) { mutableStateOf(false) }
    var left by remember(visible) { mutableIntStateOf(seconds) }
    val ctx = androidx.compose.ui.platform.LocalContext.current

    // Open the ad in the real browser: an Adsterra Direct Link is built for a
    // browser (redirects, popunder, anti-bot JS). Inside a WebView it renders an
    // empty white page, so the ad is launched as a normal ACTION_VIEW intent
    // while this dialog keeps the countdown and the reward button.
    LaunchedEffect(visible) {
        if (!visible) return@LaunchedEffect
        val opened = runCatching {
            ctx.startActivity(
                Intent(Intent.ACTION_VIEW, Uri.parse(adUrl)).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                },
            )
        }.isSuccess
        if (opened) {
            loaded = true
        } else {
            onFailed(if (isFa) "مرورگری برای باز کردن تبلیغ پیدا نشد" else "No browser to open the ad")
        }
    }

    LaunchedEffect(loaded) {
        if (!loaded) return@LaunchedEffect
        while (left > 0) {
            delay(1000)
            left--
        }
    }

    Dialog(
        onDismissRequest = onClosed,
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            dismissOnBackPress = false,
            dismissOnClickOutside = false,
        ),
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .background(Color(0xFF07070C))
                .statusBarsPadding()
                .navigationBarsPadding(),
        ) {
            // Header: close (no reward) + countdown
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = if (isFa) "تبلیغ" else "Ad",
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    color = AimobixColors.TextSecondary,
                )
                Text(
                    text = if (left > 0)
                        (if (isFa) "جایزه تا ${left} ثانیه" else "Reward in ${left}s")
                    else
                        (if (isFa) "جایزه آماده است" else "Reward ready"),
                    fontSize = 11.5.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = if (left > 0) AimobixColors.TextSecondary else AimobixColors.ConnectedGreen,
                )
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .background(Color.White.copy(alpha = 0.08f))
                        .clickable { onClosed() }
                        .padding(horizontal = 10.dp, vertical = 4.dp),
                ) {
                    Text(text = "✕", fontSize = 13.sp, color = AimobixColors.TextPrimary)
                }
            }

            Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                Column(
                    modifier = Modifier.fillMaxSize().padding(24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center,
                ) {
                    Text(text = "🦁", fontSize = 54.sp)
                    Spacer(modifier = Modifier.height(14.dp))
                    Text(
                        text = if (isFa)
                            "تبلیغ در مرورگر باز شد. بعد از دیدن آن، به این صفحه برگرد و دکمهٔ زیر را بزن."
                        else
                            "The ad opened in your browser. Come back after watching it and tap the button below.",
                        fontSize = 13.sp,
                        lineHeight = 20.sp,
                        color = AimobixColors.TextSecondary,
                        textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                    )
                }
                if (!loaded) {
                    CircularProgressIndicator(
                        modifier = Modifier.align(Alignment.Center),
                        color = AimobixColors.AmberMid,
                    )
                }
            }


            // Reward bar
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(12.dp)
                    .height(46.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(
                        if (left > 0 || !loaded) AimobixColors.AmberMid.copy(alpha = 0.32f) else AimobixColors.AmberMid
                    )
                    .clickable(enabled = left == 0 && loaded) { onRewarded() },
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = if (left > 0 || !loaded)
                        (if (isFa) "لطفاً تبلیغ را ببینید…" else "Please watch the ad…")
                    else
                        (if (isFa) "دریافت ${SessionClock.AD_REWARD_MINUTES} دقیقه زمان" else "Claim ${SessionClock.AD_REWARD_MINUTES} min"),
                    fontSize = 13.5.sp,
                    fontWeight = FontWeight.Bold,
                    color = Color.Black,
                )
            }
        }
    }
}
