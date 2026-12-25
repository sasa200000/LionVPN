package io.aimobix.vpn.engine.windscribe

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class WindscribeCaptchaTest {
    @Test fun decodesAsciiArtFromAuthTokenEnvelope() {
        val art = "  _  \n |_| \n"
        val encoded = java.util.Base64.getEncoder().encodeToString(art.toByteArray(Charsets.UTF_8))
        val pre = JSONObject().put(
            "authToken", "pre-token",
        ).put("captcha", JSONObject().put("ascii_art", encoded))
        assertEquals(art, WindscribeEngine().captchaChallengeOf(pre))
    }

    @Test fun fallsBackToRawChallengeFields() {
        val pre = JSONObject().put("captchaChallenge", "type the word river")
        assertEquals("type the word river", WindscribeEngine().captchaChallengeOf(pre))
        val plain = JSONObject().put("authToken", "pre-token")
        assertEquals("", WindscribeEngine().captchaChallengeOf(plain))
    }

    @Test fun decodeFallsBackToRawTextWhenNotBase64() {
        val engine = WindscribeEngine()
        assertEquals("not!base64!!", engine.decodeCaptchaArt("not!base64!!"))
        assertTrue(engine.decodeCaptchaArt("aGVsbG8=").isNotEmpty())
    }
}
