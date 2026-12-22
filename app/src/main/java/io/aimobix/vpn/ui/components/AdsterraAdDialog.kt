package io.aimobix.vpn.ui.components

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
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
import androidx.compose.ui.viewinterop.AndroidView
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
    var failed by remember(visible) { mutableStateOf(false) }
    var left by remember(visible) { mutableIntStateOf(seconds) }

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
                if (!failed) {
                    AndroidView(
                        modifier = Modifier.fillMaxSize(),
                        factory = { ctx: Context ->
                            WebView(ctx).apply {
                                settings.javaScriptEnabled = true
                                settings.domStorageEnabled = true
                                settings.loadWithOverviewMode = true
                                settings.useWideViewPort = true
                                settings.setSupportMultipleWindows(false)
                                settings.javaScriptCanOpenWindowsAutomatically = false
                                settings.mediaPlaybackRequiresUserGesture = true
                                webViewClient = object : WebViewClient() {
                                    override fun onPageFinished(view: WebView?, url: String?) {
                                        loaded = true
                                    }

                                    override fun onReceivedError(
                                        view: WebView?,
                                        request: WebResourceRequest?,
                                        error: android.webkit.WebResourceError?,
                                    ) {
                                        // Only the main frame matters; ad iframes fail all the time.
                                        if (request?.isForMainFrame == true) {
                                            failed = true
                                            onFailed(error?.description?.toString().orEmpty().ifBlank { "load error" })
                                        }
                                    }

                                    override fun shouldOverrideUrlLoading(
                                        view: WebView?,
                                        request: WebResourceRequest?,
                                    ): Boolean {
                                        val url = request?.url?.toString().orEmpty()
                                        // Keep http(s) inside the WebView; hand app-scheme
                                        // links (intent:, market:) to the system, block the rest.
                                        if (url.startsWith("http")) return false
                                        return try {
                                            view?.context?.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
                                            true
                                        } catch (_: Exception) {
                                            true
                                        }
                                    }
                                }
                                loadUrl(adUrl)
                            }
                        },
                    )
                } else {
                    Column(
                        modifier = Modifier.fillMaxSize().padding(24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.Center,
                    ) {
                        Text(
                            text = if (isFa) "تبلیغ بارگذاری نشد" else "The ad could not load",
                            fontSize = 13.sp,
                            color = AimobixColors.ErrorRed,
                        )
                    }
                }
                if (!loaded && !failed) {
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
