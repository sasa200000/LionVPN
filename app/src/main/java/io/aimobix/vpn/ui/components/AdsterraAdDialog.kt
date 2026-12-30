package io.aimobix.vpn.ui.components

import android.content.Intent
import android.net.Uri
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.foundation.background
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
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.resume

/**
 * Rewarded ad from Adsterra, shown full-screen.
 *
 * The ad loads INSIDE the dialog in a real WebView with JavaScript on: the ad
 * network's page is a JS/Cloudflare interstitial that renders as an empty
 * white box without it — which is why the old "open in browser" flow showed
 * nothing useful when the browser was blocked or blank. "Open in browser"
 * stays as a fallback chip. The reward button unlocks [seconds] after the page
 * finished loading (a hard timeout covers pages that never report completion),
 * so a stuck page can never trap the user. Closing early calls [onClosed]
 * without a reward.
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
    onFallbackToHouse: (() -> Unit)? = null,
) {
    if (!visible) return
    val isFa = language == AppLanguage.FA
    var loaded by remember(visible) { mutableStateOf(false) }
    var loadFailed by remember(visible) { mutableStateOf(false) }
    var left by remember(visible) { mutableIntStateOf(seconds) }
    var webView by remember(visible) { mutableStateOf<WebView?>(null) }
    val ctx = androidx.compose.ui.platform.LocalContext.current

    fun openInBrowser() {
        runCatching {
            ctx.startActivity(
                Intent(Intent.ACTION_VIEW, Uri.parse(adUrl)).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                },
            )
        }.onFailure {
            onFailed(if (isFa) "مرورگری برای باز کردن تبلیغ پیدا نشد" else "No browser to open the ad")
        }
    }

    // Countdown starts once the page finished loading (or failed / timed out).
    LaunchedEffect(loaded) {
        if (!loaded) return@LaunchedEffect
        while (left > 0) {
            delay(1000)
            left--
        }
    }
    // Hard timeout: a page that never reports completion must not disable the reward forever.
    LaunchedEffect(visible) {
        delay(12_000)
        if (!loaded) loaded = true
    }
    // Blank-page guard: some networks answer with an empty 200 (or the
    // interstitial never executes), which used to sit on screen as a white
    // box. If the body is still empty a few seconds after load, show the
    // fallback instead.
    LaunchedEffect(loaded, loadFailed) {
        if (!loaded || loadFailed) return@LaunchedEffect
        delay(7_000)
        val htmlLen = withTimeoutOrNull(3_000) {
            suspendCancellableCoroutine<String?> { cont ->
                val wv = webView
                if (wv == null) {
                    cont.resume(null)
                } else {
                    wv.evaluateJavascript("(document.body ? document.body.innerHTML.length : 0)") { value ->
                        if (cont.isActive) cont.resume(value)
                    }
                }
            }
        }
        // Empty body, or a WebView too stuck to even answer JS -> offer fallback.
        if (htmlLen == null || (htmlLen.trim('"').toIntOrNull() ?: 0) < 4) loadFailed = true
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
            // Header: title + countdown + open-in-browser + close (no reward)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 8.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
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
                    modifier = Modifier.weight(1f),
                )
                if (onFallbackToHouse != null) {
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .background(Color.White.copy(alpha = 0.08f))
                            .clickable { onFallbackToHouse() }
                            .padding(horizontal = 10.dp, vertical = 4.dp),
                    ) {
                        Text(
                            text = if (isFa) "🏠 داخلی" else "🏠 House",
                            fontSize = 11.sp,
                            color = AimobixColors.TextPrimary,
                        )
                    }
                }
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .background(Color.White.copy(alpha = 0.08f))
                        .clickable { openInBrowser() }
                        .padding(horizontal = 10.dp, vertical = 4.dp),
                ) {
                    Text(
                        text = if (isFa) "🌐 مرورگر" else "🌐 Browser",
                        fontSize = 11.sp,
                        color = AimobixColors.TextPrimary,
                    )
                }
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

            // The ad itself: a real WebView with JS + DOM storage enabled.
            Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                AndroidView(
                    factory = { viewCtx ->
                        WebView(viewCtx).apply {
                            // The ad page sets cookies (incl. the CDN challenge
                            // clearance) — without them it renders a blank box.
                            android.webkit.CookieManager.getInstance().setAcceptCookie(true)
                            android.webkit.CookieManager.getInstance().setAcceptThirdPartyCookies(this, true)
                            settings.javaScriptEnabled = true
                            settings.domStorageEnabled = true
                            settings.mediaPlaybackRequiresUserGesture = false
                            settings.useWideViewPort = true
                            settings.loadWithOverviewMode = true
                            settings.allowFileAccess = false
                            settings.allowContentAccess = false
                            settings.userAgentString =
                                "Mozilla/5.0 (Linux; Android 13; Mobile) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36"
                            webViewClient = object : WebViewClient() {
                                override fun onPageFinished(view: WebView?, url: String?) {
                                    loaded = true
                                }

                                override fun onReceivedError(
                                    view: WebView?,
                                    request: WebResourceRequest?,
                                    error: WebResourceError?,
                                ) {
                                    if (request?.isForMainFrame == true) {
                                        loadFailed = true
                                        loaded = true
                                    }
                                }
                            }
                            loadUrl(adUrl)
                            webView = this
                        }
                    },
                    modifier = Modifier.fillMaxSize(),
                )
                if (!loaded) {
                    CircularProgressIndicator(
                        modifier = Modifier.align(Alignment.Center),
                        color = AimobixColors.AmberMid,
                    )
                }
                if (loadFailed) {
                    Column(
                        modifier = Modifier
                            .align(Alignment.Center)
                            .padding(24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Text(
                            text = if (isFa)
                                "تبلیغ در این صفحه باز نشد. در مرورگر باز کنید یا دوباره تلاش کنید."
                            else
                                "The ad could not load here. Open it in the browser or retry.",
                            fontSize = 13.sp,
                            lineHeight = 20.sp,
                            color = AimobixColors.TextSecondary,
                            textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                        )
                        if (onFallbackToHouse != null) {
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(12.dp))
                                    .background(AimobixColors.ConnectedGreen.copy(alpha = 0.22f))
                                    .clickable { onFallbackToHouse() }
                                    .padding(horizontal = 16.dp, vertical = 9.dp),
                            ) {
                                Text(
                                    text = if (isFa) "تبلیغ داخلی ببین (همیشه کار می‌کند)" else "Watch the built-in ad (always works)",
                                    fontSize = 12.5.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = AimobixColors.TextPrimary,
                                )
                            }
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(12.dp))
                                    .background(AimobixColors.AmberMid.copy(alpha = 0.25f))
                                    .clickable { openInBrowser() }
                                    .padding(horizontal = 14.dp, vertical = 8.dp),
                            ) {
                                Text(
                                    text = if (isFa) "باز کردن در مرورگر" else "Open in browser",
                                    fontSize = 12.5.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = AimobixColors.TextPrimary,
                                )
                            }
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(12.dp))
                                    .background(Color.White.copy(alpha = 0.08f))
                                    .clickable {
                                        loadFailed = false
                                        loaded = false
                                        left = seconds
                                        webView?.loadUrl(adUrl)
                                    }
                                    .padding(horizontal = 14.dp, vertical = 8.dp),
                            ) {
                                Text(
                                    text = if (isFa) "تلاش دوباره" else "Retry",
                                    fontSize = 12.5.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = AimobixColors.TextPrimary,
                                )
                            }
                        }
                    }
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
