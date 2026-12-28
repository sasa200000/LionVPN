package io.aimobix.vpn

import io.aimobix.vpn.engine.mihomo.MihomoConfigBuilder
import io.aimobix.vpn.engine.mihomo.MihomoConfigValidator
import io.aimobix.vpn.engine.singbox.SingBoxConfigBuilder
import io.aimobix.vpn.engine.xray.XrayProfile
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Host-side rules for the two native-binary config builders: the config
 * shapes must match what the real sing-box 1.14 / Mihomo 1.19 binaries
 * accept, and no branch may throw on a well-formed profile.
 */
class NativeCoreConfigBuilderTest {

    private fun profile(
        protocol: String = "vless",
        network: String = "tcp",
        security: String = "tls",
        server: String = "example.com",
        port: Int = 443,
    ) = XrayProfile(
        protocol = protocol,
        remarks = "test",
        server = server,
        serverPort = port,
        password = "uuid-1234-5678-90ab-cdef01234567",
        method = "auto",
        network = network,
        security = security,
        sn = "example.com",
        host = "example.com",
        path = "/ws",
        fingerprint = "chrome",
        alpn = "h2,http/1.1",
    )

    // ------------------------------------------------------------ sing-box

    @Test
    fun singBoxTunnelConfigHasMixedInboundAndRouteFinal() {
        val json = JSONObject(SingBoxConfigBuilder.buildConfig(profile(), listOf("1.1.1.1")))
        val inbound = json.getJSONArray("inbounds").getJSONObject(0)
        assertEquals("mixed", inbound.getString("type"))
        assertEquals("127.0.0.1", inbound.getString("listen"))
        assertEquals(SingBoxConfigBuilder.MIXED_PORT, inbound.getInt("listen_port"))
        assertFalse(inbound.getBoolean("set_system_proxy"))
        assertEquals(SingBoxConfigBuilder.PROXY_TAG, json.getJSONObject("route").getString("final"))
        assertTrue(json.getJSONObject("route").getBoolean("auto_detect_interface"))
    }

    @Test
    fun singBoxOutboundCarriesTransportAndTlsForVless() {
        val out = SingBoxConfigBuilder.outboundOf(profile(network = "ws", security = "tls"))
        assertEquals("vless", out.getString("type"))
        assertEquals("ws", out.getJSONObject("transport").getString("type"))
        assertEquals("/ws", out.getJSONObject("transport").getString("path"))
        val tls = out.getJSONObject("tls")
        assertTrue(tls.getBoolean("enabled"))
        assertTrue(tls.getJSONObject("utls").getBoolean("enabled"))
        assertEquals("chrome", tls.getJSONObject("utls").getString("fingerprint"))
        assertEquals("example.com", tls.getString("server_name"))
    }

    @Test
    fun singBoxRealityOutboundHasRealityBlock() {
        val p = profile(security = "reality").copy(
            publicKey = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abc",
            shortId = "abcd1234",
        )
        val tls = SingBoxConfigBuilder.outboundOf(p).getJSONObject("tls")
        val reality = tls.getJSONObject("reality")
        assertTrue(reality.getBoolean("enabled"))
        assertEquals("abcd1234", reality.getString("short_id"))
        assertFalse(reality.getString("public_key").contains('-'))
    }

    @Test
    fun singBoxHysteria2CarriesObfsAndPortHopping() {
        val p = profile(protocol = "hysteria2").copy(
            security = "",
            alpn = "",
            obfsPassword = "salamander-pw",
            portHopping = "20000:30000",
            portHoppingInterval = "15",
            bandwidthUp = "50 mbps",
            bandwidthDown = "100 mbps",
        )
        val out = SingBoxConfigBuilder.outboundOf(p)
        assertEquals("hysteria2", out.getString("type"))
        assertEquals("salamander-pw", out.getJSONObject("obfs").getString("password"))
        assertEquals(50, out.getInt("up_mbps"))
        assertEquals(100, out.getInt("down_mbps"))
        assertEquals("15s", out.getString("hop_interval"))
        assertEquals(1, out.getJSONArray("server_ports").length())
        assertEquals("h3", out.getJSONObject("tls").getJSONArray("alpn").getString(0))
    }

    @Test
    fun singBoxWireguardIsAnEndpointNotAnOutbound() {
        val p = profile(protocol = "wireguard").copy(
            security = "",
            publicKey = "Z1XXLsKYkYxuiYjJIkRvtIKFepCYHTgON+GwPq7SOV4=",
            secretKey = "YNXtAzepDqRv9H52osJVDQnznT5AM11eCK3ESpwSt04=",
            localAddress = "172.16.0.2/32",
            mtu = 1408,
            reserved = "1,2,3",
        )
        val json = JSONObject(SingBoxConfigBuilder.buildConfig(p, listOf("1.1.1.1")))
        assertTrue(json.has("endpoints"))
        assertEquals(1, json.getJSONArray("endpoints").length())
        val ep = json.getJSONArray("endpoints").getJSONObject(0)
        assertEquals("wireguard", ep.getString("type"))
        assertEquals(1408, ep.getInt("mtu"))
        val addresses = ep.getJSONArray("address")
        assertTrue(addresses.length() >= 2)
        assertEquals("172.16.0.2/32", addresses.getString(0))
        assertEquals(SingBoxConfigBuilder.ULA_ADDRESS, addresses.getString(1))
        val peer = ep.getJSONArray("peers").getJSONObject(0)
        assertEquals(3, peer.getJSONArray("reserved").length())
        // No plain wireguard outbound may exist (removed in sing-box 1.13).
        for (i in 0 until json.getJSONArray("outbounds").length()) {
            val tb = json.getJSONArray("outbounds").getJSONObject(i).getString("type")
            assertFalse("wireguard outbound must not be emitted", tb == "wireguard")
        }
    }

    @Test
    fun singBoxRouteSendsPrivateIpsDirectAndOptionalAdReject() {
        val withAds = JSONObject(SingBoxConfigBuilder.buildConfig(profile(), listOf("1.1.1.1"), blockAds = true))
        val rules = withAds.getJSONObject("route").getJSONArray("rules")
        var sawPrivate = false
        var sawReject = false
        for (i in 0 until rules.length()) {
            val r = rules.getJSONObject(i)
            if (r.optBoolean("ip_is_private", false)) sawPrivate = true
            if (r.optString("action") == "reject") sawReject = true
        }
        assertTrue(sawPrivate)
        assertTrue(sawReject)
        val plain = JSONObject(SingBoxConfigBuilder.buildConfig(profile(), listOf("1.1.1.1"), blockAds = false))
        val plainRules = plain.getJSONObject("route").getJSONArray("rules")
        for (i in 0 until plainRules.length()) {
            assertFalse(plainRules.getJSONObject(i).optString("action") == "reject")
        }
    }

    @Test
    fun singBoxDnsUsesFakeIpAndTlsByDefault() {
        val json = JSONObject(SingBoxConfigBuilder.buildConfig(profile(), listOf("1.1.1.1")))
        val dns = json.getJSONObject("dns")
        assertTrue(dns.getJSONObject("fakeip").getBoolean("enabled"))
        assertEquals("tls://1.1.1.1", dns.getJSONArray("servers").getJSONObject(0).getString("address"))
    }

    @Test
    fun singBoxUnsupportedProtocolFailsLoudly() {
        var threw = false
        try {
            SingBoxConfigBuilder.outboundOf(profile(protocol = "wireguard2"))
        } catch (e: IllegalArgumentException) {
            threw = true
        }
        assertTrue(threw)
    }

    // ------------------------------------------------------------ mihomo

    @Test
    fun mihomoConfigHasMixedListenerProxyAndRules() {
        val raw = MihomoConfigBuilder.buildConfig(profile(network = "ws", security = "tls"), listOf("1.1.1.1"))
        val sections = MihomoConfigValidator.parse(raw)
        assertTrue(sections.containsKey("mixed-port"))
        assertTrue(raw.contains("mixed-port: ${MihomoConfigBuilder.MIXED_PORT}"))
        assertTrue(raw.contains("mode: rule"))
        assertTrue(raw.contains("MATCH,${MihomoConfigBuilder.PROXY_NAME}"))
        val proxy = MihomoConfigValidator.proxyOf(raw)
        assertEquals("vless", proxy.getString("type"))
        assertEquals("example.com", proxy.getString("server"))
        assertEquals(443, proxy.getInt("port"))
        assertEquals("ws", proxy.getString("network"))
        assertEquals("example.com", proxy.getJSONObject("ws-opts").getJSONObject("headers").getString("Host"))
        assertTrue(proxy.getBoolean("tls"))
        assertEquals("example.com", proxy.getString("servername"))
    }

    @Test
    fun mihomoRealityProxyCarriesFingerprintAndRealityOpts() {
        val p = profile(security = "reality").copy(
            publicKey = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abc",
            shortId = "abcd1234",
            fingerprint = "chrome",
        )
        val proxy = MihomoConfigValidator.proxyOf(
            MihomoConfigBuilder.buildConfig(p, listOf("1.1.1.1")),
        )
        assertEquals("chrome", proxy.getString("client-fingerprint"))
        val reality = proxy.getJSONObject("reality-opts")
        assertEquals("abcd1234", reality.getString("short-id"))
        assertFalse(reality.getString("public-key").contains('-'))
    }

    @Test
    fun mihomoHysteria2ProxyUsesSalamanderFields() {
        val p = profile(protocol = "hysteria2").copy(
            security = "",
            obfsPassword = "xy",
            portHopping = "20000:30000",
        )
        val proxy = MihomoConfigValidator.proxyOf(MihomoConfigBuilder.buildConfig(p, listOf("1.1.1.1")))
        assertEquals("hysteria2", proxy.getString("type"))
        assertEquals("salamander", proxy.getString("obfs"))
        assertEquals("xy", proxy.getString("obfs-password"))
        assertEquals("20000:30000", proxy.getString("ports"))
        assertTrue(proxy.getBoolean("tls"))
    }

    @Test
    fun mihomoRejectsWireguardWithAClearMessage() {
        var message = ""
        try {
            MihomoConfigBuilder.proxyBlock(profile(protocol = "wireguard", security = ""))
        } catch (e: IllegalArgumentException) {
            message = e.message.orEmpty()
        }
        assertTrue(message.contains("wireguard", ignoreCase = true))
    }

    @Test
    fun mihomoValidatorRejectsMissingSections() {
        var threw = false
        try {
            MihomoConfigValidator.parse("mode: rule\nrules:\n  - MATCH,DIRECT\n")
        } catch (e: IllegalArgumentException) {
            threw = true
        }
        assertTrue(threw)
    }

    @Test
    fun singBoxAndMihomoUseDistinctLoopbackPorts() {
        assertNotNull(SingBoxConfigBuilder.MIXED_PORT)
        assertTrue(SingBoxConfigBuilder.MIXED_PORT != MihomoConfigBuilder.MIXED_PORT)
        assertTrue(SingBoxConfigBuilder.MIXED_PORT != 20810)
        assertTrue(MihomoConfigBuilder.MIXED_PORT != 20810)
    }
}
