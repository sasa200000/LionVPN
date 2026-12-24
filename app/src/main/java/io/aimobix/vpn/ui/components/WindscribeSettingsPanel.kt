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
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.aimobix.vpn.engine.MethodRegistry
import io.aimobix.vpn.engine.windscribe.WindscribeEngine
import io.aimobix.vpn.engine.windscribe.WindscribeStore
import io.aimobix.vpn.model.AppLanguage
import io.aimobix.vpn.ui.theme.AimobixColors
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * Windscribe account panel: sign in with username/password (+ optional
 * 2FA / captcha answer), sign out, and show the signed-in account.
 * The password is never persisted (one login call only).
 */
@Composable
internal fun WindscribeSettingsPanel(language: AppLanguage, onChanged: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val fa = language == AppLanguage.FA
    val engine = remember { MethodRegistry.engineFor(WindscribeEngine.ID) as? WindscribeEngine }
    var signedInUser by remember { mutableStateOf(WindscribeStore.session(context)?.username.orEmpty()) }
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var twoFa by remember { mutableStateOf("") }
    var captcha by remember { mutableStateOf(engine?.lastCaptchaChallenge.orEmpty()) }
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf("") }

    fun doLogin() {
        if (username.isBlank() || password.isBlank() || busy) return
        busy = true
        message = ""
        scope.launch(Dispatchers.IO) {
            val outcome = try {
                engine?.login(context, username.trim(), password, twoFa.trim(), captcha.trim())
                    ?: WindscribeEngine.LoginOutcome.Failed("Windscribe engine unavailable")
            } catch (e: CancellationException) {
                throw e
            } catch (t: Throwable) {
                WindscribeEngine.LoginOutcome.Failed(t.message ?: t.javaClass.simpleName)
            }
            scope.launch(Dispatchers.Main) {
                busy = false
                password = ""
                when (outcome) {
                    is WindscribeEngine.LoginOutcome.Success -> {
                        signedInUser = outcome.username
                        message = if (fa) "وارد شدید ✓" else "Signed in ✓"
                        onChanged()
                    }
                    is WindscribeEngine.LoginOutcome.CaptchaRequired -> {
                        captcha = ""
                        message = (if (fa) "کپچا لازم است" else "Captcha required") +
                            outcome.challenge.ifBlank { "" }.let { if (it.isBlank()) "" else ": $it" } +
                            if (fa) " — پاسخ را وارد و دوباره تلاش کنید." else " — enter the answer and retry."
                    }
                    is WindscribeEngine.LoginOutcome.Failed -> {
                        message = outcome.message
                    }
                }
            }
        }
    }

    CompositionLocalProvider(androidx.compose.material3.LocalContentColor provides AimobixColors.TextPrimary) {
        Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            if (signedInUser.isNotBlank()) {
                Text(
                    text = if (fa) "وارد شده: $signedInUser" else "Signed in: $signedInUser",
                    fontSize = 13.sp,
                    color = AimobixColors.TextPrimary,
                )
                Button(onClick = {
                    engine?.logout(context)
                    signedInUser = ""
                    message = if (fa) "خروج انجام شد." else "Signed out."
                    onChanged()
                }) {
                    Text(if (fa) "خروج از حساب" else "Sign out")
                }
            } else {
                Text(if (fa) "نام کاربری" else "Username", fontSize = 12.sp, color = AimobixColors.TextSecondary)
                BasicTextField(
                    value = username,
                    onValueChange = { username = it },
                    textStyle = TextStyle(color = AimobixColors.TextPrimary, fontSize = 14.sp),
                    cursorBrush = SolidColor(AimobixColors.AmberGold),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Text(if (fa) "رمز عبور" else "Password", fontSize = 12.sp, color = AimobixColors.TextSecondary)
                BasicTextField(
                    value = password,
                    onValueChange = { password = it },
                    textStyle = TextStyle(color = AimobixColors.TextPrimary, fontSize = 14.sp),
                    cursorBrush = SolidColor(AimobixColors.AmberGold),
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Text(if (fa) "کد تأیید دو مرحله‌ای (اختیاری)" else "2FA code (optional)", fontSize = 12.sp, color = AimobixColors.TextSecondary)
                BasicTextField(
                    value = twoFa,
                    onValueChange = { twoFa = it },
                    textStyle = TextStyle(color = AimobixColors.TextPrimary, fontSize = 14.sp),
                    cursorBrush = SolidColor(AimobixColors.AmberGold),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (captcha.isNotBlank() || engine?.lastCaptchaChallenge?.isNotBlank() == true) {
                    Text(if (fa) "پاسخ کپچا" else "Captcha answer", fontSize = 12.sp, color = AimobixColors.TextSecondary)
                    BasicTextField(
                        value = captcha,
                        onValueChange = { captcha = it },
                        textStyle = TextStyle(color = AimobixColors.TextPrimary, fontSize = 14.sp),
                        cursorBrush = SolidColor(AimobixColors.AmberGold),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(enabled = !busy, onClick = { doLogin() }) {
                        Text(if (busy) (if (fa) "در حال ورود…" else "Signing in…") else (if (fa) "ورود" else "Sign in"))
                    }
                }
            }
            if (message.isNotBlank()) {
                Text(message, fontSize = 12.sp, color = AimobixColors.TextSecondary)
            }
        }
    }
}
