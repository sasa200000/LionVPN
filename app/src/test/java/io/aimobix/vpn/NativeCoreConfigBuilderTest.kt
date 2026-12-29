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
        // sing-box 1.14 decodes the key with raw URL-safe base64: no '=' padding
        // and no '/' - either one makes the core refuse to start.
        val key = reality.getString("public_key")
        assertFalse("padded reality key rejected by sing-box", key.contains('='))
        assertFalse("standard-alphabet reality key rejected by sing-box", key.contains('/'))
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
    fun singBoxDnsUsesNewServerObjectsAndNoLegacyFakeIp() {
        val json = JSONObject(SingBoxConfigBuilder.buildConfig(profile(), listOf("1.1.1.1")))
        val dns = json.getJSONObject("dns")
        // Legacy `dns.fakeip` and `servers[].address` were removed in 1.14.0;
        // a config carrying them is rejected before the listener binds.
        assertFalse("legacy fakeip block rejected by sing-box 1.14", dns.has("fakeip"))
        val server = dns.getJSONArray("servers").getJSONObject(0)
        assertEquals("udp", server.getString("type"))
        assertEquals("1.1.1.1", server.getString("server"))
        // The first server must be the default domain resolver target.
        assertEquals(SingBoxConfigBuilder.DNS_TAG, server.getString("tag"))
        assertEquals(SingBoxConfigBuilder.DNS_TAG, json.getJSONObject("route").getString("default_domain_resolver"))
    }

    @Test
    fun singBoxDnsMapsDoTAndDoHToNewServerTypes() {
        val dot = SingBoxConfigBuilder.dnsServerEntry("t", "tls://one.one.one.one")
        assertEquals("tls", dot.getString("type"))
        assertEquals("one.one.one.one", dot.getString("server"))
        assertEquals(853, dot.getInt("server_port"))
        val doh = SingBoxConfigBuilder.dnsServerEntry("h", "https://1.1.1.1/dns-query")
        assertEquals("https", doh.getString("type"))
        assertEquals("1.1.1.1", doh.getString("server"))
        assertEquals("/dns-query", doh.getString("path"))
        assertEquals("cloudflare-dns.com", doh.getJSONObject("tls").getString("server_name"))
    }

    @Test
    fun singBoxConfigHasNoRemovedDnsOutbound() {
        val json = JSONObject(SingBoxConfigBuilder.buildConfig(profile(), listOf("1.1.1.1")))
        val outbounds = json.getJSONArray("outbounds")
        for (i in 0 until outbounds.length()) {
            val type = outbounds.getJSONObject(i).getString("type")
            assertFalse("dns outbound was removed in sing-box 1.13", type == "dns")
        }
    }

    @Test
    fun singBoxDomainDnsEndpointGetsAnIpBootstrapResolver() {
        // A DoT/DoH preset is a DOMAIN (tcp://one.one.one.one:853). sing-box
        // cannot resolve a DNS server's own hostname without some other server
        // addressed by IP, so without a bootstrap the core refuses to start
        // ("missing domain resolver for domain server address") and every
        // connect times out waiting for the SOCKS listener.
        val json = JSONObject(
            SingBoxConfigBuilder.buildConfig(profile(), listOf("tcp://one.one.one.one:853")),
        )
        val servers = json.getJSONObject("dns").getJSONArray("servers")
        val tags = (0 until servers.length()).map { servers.getJSONObject(it).getString("tag") }
        val bootstrap = servers.getJSONObject(0)
        assertEquals(SingBoxConfigBuilder.BOOTSTRAP_TAG, bootstrap.getString("tag"))
        assertEquals(SingBoxConfigBuilder.BOOTSTRAP_SERVER, bootstrap.getString("server"))
        // The domain server must point its resolver at the IP bootstrap.
        val dot = (0 until servers.length())
            .map { servers.getJSONObject(it) }
            .first { it.optString("server") == "one.one.one.one" }
        assertEquals(SingBoxConfigBuilder.BOOTSTRAP_TAG, dot.getString("domain_resolver"))
        // route.default_domain_resolver must be an IP-literal server too.
        val resolver = json.getJSONObject("route").getString("default_domain_resolver")
        assertTrue("resolver must be a known server tag", resolver in tags)
        assertEquals(SingBoxConfigBuilder.BOOTSTRAP_TAG, resolver)
    }

    @Test
    fun singBoxPlainIpDnsEndpointNeedsNoBootstrap() {
        val json = JSONObject(SingBoxConfigBuilder.buildConfig(profile(), listOf("1.1.1.1")))
        val servers = json.getJSONObject("dns").getJSONArray("servers")
        for (i in 0 until servers.length()) {
            assertFalse(
                "IP-literal endpoints must not gain a bootstrap",
                servers.getJSONObject(i).has("domain_resolver"),
            )
        }
        val tags = (0 until servers.length()).map { servers.getJSONObject(it).getString("tag") }
        assertFalse(SingBoxConfigBuilder.BOOTSTRAP_TAG in tags)
        assertEquals(SingBoxConfigBuilder.DNS_TAG, json.getJSONObject("route").getString("default_domain_resolver"))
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
        // Mihomo decodes the key with raw URL-safe base64: no '=' padding and
        // no '/' - either one yields "invalid REALITY public key".
        val key = reality.getString("public-key")
        assertFalse("padded reality key rejected by Mihomo", key.contains('='))
        assertFalse("standard-alphabet reality key rejected by Mihomo", key.contains('/'))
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
    fun mihomoEmitsANativeWireguardProxy() {
        // Mihomo 1.19 has a first-class wireguard proxy, so a WG profile must
        // produce a usable block instead of throwing ("needs a .conf").
        val wg = profile(protocol = "wireguard", security = "").copy(
            secretKey = "cHJpdmtleXByaXZrZXlwcml2a2V5cHJpdmtleQ==",
            publicKey = "cHVibGlja2V5cHVibGlja2V5cHVibGlja2V5cHVibGlj",
            localAddress = "10.0.0.2/32",
            mtu = 1280,
        )
        val proxy = MihomoConfigValidator.proxyOf(MihomoConfigBuilder.buildConfig(wg, listOf("1.1.1.1")))
        assertEquals("wireguard", proxy.getString("type"))
        // `ip` is mandatory: without it Mihomo aborts with "missing local address".
        assertEquals("10.0.0.2/32", proxy.getString("ip"))
        assertEquals(1280, proxy.getInt("mtu"))
        assertTrue(proxy.getBoolean("udp"))
        assertEquals(profile(protocol = "wireguard", security = "").server, proxy.getString("server"))
        // WG keys are standard base64 WITH padding (raw keys are rejected).
        assertTrue(proxy.getString("private-key").endsWith("="))
        assertFalse("wireguard must not be wrapped in TLS", proxy.has("tls"))
    }

    @Test
    fun mihomoWireguardGetsALocalAddressWhenTheProfileHasNone() {
        val wg = profile(protocol = "wireguard", security = "").copy(
            secretKey = "cHJpdmtleXByaXZrZXlwcml2a2V5cHJpdmtleQ==",
            publicKey = "cHVibGlja2V5cHVibGlja2V5cHVibGlja2V5cHVibGlj",
            localAddress = "",
        )
        val proxy = MihomoConfigValidator.proxyOf(MihomoConfigBuilder.buildConfig(wg, listOf("1.1.1.1")))
        assertEquals(MihomoConfigBuilder.DEFAULT_WG_IPV4, proxy.getString("ip"))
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
