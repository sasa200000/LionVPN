package io.aimobix.vpn.engine.outline

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class OutlineStoreTest {

    private fun ssLink(host: String, port: Int, remark: String): String {
        val userinfo = Base64.getEncoder().encodeToString("aes-256-gcm:pass".toByteArray())
        return "ss://$userinfo@$host:$port#$remark"
    }

    @Test fun keepsOnlySsLinesFromMixedBody() {
        val body = """
            vless://11111111-1111-1111-1111-111111111111@198.51.100.7:443?security=tls#nope
            ${ssLink("192.0.2.10", 8388, "keep-me")}
            trojan://secret@198.51.100.9:443#nope
        """.trimIndent()
        val lines = OutlineStore.ssLines(body)
        assertEquals(1, lines.size)
        assertTrue(lines[0].startsWith("ss://"))
    }

    @Test fun decodesBase64WholeBody() {
        val plain = listOf(
            ssLink("192.0.2.11", 443, "a"),
            ssLink("192.0.2.12", 8388, "b"),
        ).joinToString("\n")
        val body = Base64.getEncoder().encodeToString(plain.toByteArray())
        assertEquals(2, OutlineStore.ssLines(body).size)
    }

    @Test fun emptyBodyYieldsNothing() {
        assertTrue(OutlineStore.ssLines("").isEmpty())
        assertTrue(OutlineStore.ssLines("   \n  ").isEmpty())
        assertTrue(OutlineStore.ssLines("not base64 at all!").isEmpty())
    }

    @Test fun parseOutlineDropsNonShadowsocksAndDedupes() {
        val dup = ssLink("192.0.2.20", 8388, "same")
        val lines = listOf(
            "vless://11111111-1111-1111-1111-111111111111@198.51.100.7:443?security=tls#nope",
            dup,
            dup,
            ssLink("192.0.2.21", 443, "other"),
        )
        val profiles = OutlineStore.parseOutline(lines)
        assertEquals(2, profiles.size)
        assertTrue(profiles.all { it.protocol == "shadowsocks" })
        assertEquals("192.0.2.20", profiles[0].server)
        assertEquals(8388, profiles[0].serverPort)
        assertEquals("aes-256-gcm", profiles[0].method)
        assertEquals("same", profiles[0].remarks)
    }

    @Test fun parseOutlinePreservesInputOrder() {
        val lines = listOf(
            ssLink("192.0.2.30", 443, "first"),
            ssLink("192.0.2.31", 443, "second"),
            ssLink("192.0.2.32", 443, "third"),
        )
        val profiles = OutlineStore.parseOutline(lines)
        assertEquals(listOf("192.0.2.30", "192.0.2.31", "192.0.2.32"), profiles.map { it.server })
    }
}
