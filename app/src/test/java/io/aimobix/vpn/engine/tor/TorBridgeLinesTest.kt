package io.aimobix.vpn.engine.tor

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class TorBridgeLinesTest {
    private val fingerprint = "0123456789abcdef0123456789abcdef01234567"

    @Test fun parsesAndDeduplicates() {
        val input = "Bridge obfs4 192.0.2.1:443 $fingerprint cert=abc+/ iat-mode=0"
        val result = TorBridgeLines.parse("$input\n$input\n[2001:db8::1]:9001 $fingerprint")
        assertEquals(2, result.size)
        assertEquals("obfs4", result[0].transport)
        assertEquals(null, result[1].transport)
    }

    @Test fun acceptsCrLfButRejectsBareCr() {
        val first = "snowflake 192.0.2.3:1 ice=stun:[2001:db8::1]:3478"
        val second = "meek_lite 192.0.2.2:1 url=https://example.org"
        assertEquals(2, TorBridgeLines.parse("$first\r\n$second").size)
        assertThrows(IllegalArgumentException::class.java) { TorBridgeLines.parse("$first\r$second") }
    }

    @Test fun supportsPublishedMeekAndDnsttWithoutFingerprint() {
        val meek = "meek_lite 192.0.2.20:80 url=https://example.org front=front.example"
        val dnstt = "dnstt 192.0.2.4:1 doh=https://dns.google/dns-query pubkey=abcdef domain=example.org"
        assertEquals(listOf("meek_lite", "dnstt"), TorBridgeLines.parse("$meek\n$dnstt").map { it.transport })
    }

    @Test fun rewritesDocumentationIpv6PlaceholderToDistinctTestNetIpv4() {
        val fp = "059AEB126918A33B8246E8136D565FF57753D5CF"
        val line = "webtunnel [2001:db8:63b4:6bd7:a357:7858:898e:718c]:443 $fp url=https://example.org/homesweethome ver=0.0.2"
        val torrc = TorBridgeLines.parse(line).single().torrc
        assertEquals("Bridge webtunnel 192.0.2.220:443 $fp url=https://example.org/homesweethome ver=0.0.2", torrc)
        // A second distinct endpoint must NOT collapse onto the same TEST-NET address.
        val other = "webtunnel [2001:db8:f7d3:5976:5f99:663b:3ba1:4e3a]:443 05D0531304F2DB161921D6D03CE38DB1CA2332D6 url=https://example.org/other ver=0.0.3"
        val both = TorBridgeLines.parse("$line\n$other")
        assertEquals(2, both.size)
        // torrc is "Bridge webtunnel <endpoint> ...": endpoint is the 3rd token.
        val endpoints = both.map { it.torrc.split(' ')[2] }
        assertEquals(2, endpoints.toSet().size)
        assertEquals(true, endpoints.all { it.startsWith("192.0.2.") && it.endsWith(":443") })
        // Non-documentation IPv6 passes through bracketed; real IPv4 untouched.
        assertEquals("[2001:4860:4860::8888]:443", TorBridgeLines.ipv4PlaceholderEndpoint("[2001:4860:4860::8888]:443"))
        assertEquals("203.0.113.9:9001", TorBridgeLines.ipv4PlaceholderEndpoint("203.0.113.9:9001"))
    }

    @Test fun rejectsDirectivesAndMalformedBridgeLines() {
        for (line in listOf("SocksPort 0", "obfs4 192.0.2.1:443", "example.org:443", "192.0.2.1:0", "192.0.2.1:65536", "192.0.2.1:443\u0000")) {
            assertThrows(IllegalArgumentException::class.java) { TorBridgeLines.parse(line) }
        }
    }
}
