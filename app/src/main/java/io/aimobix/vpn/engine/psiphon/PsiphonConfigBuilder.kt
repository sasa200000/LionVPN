package io.aimobix.vpn.engine.psiphon

import android.content.Context
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * Psiphon tunnel-core config builder (pure logic, JVM-testable where possible).
 *
 * Field-for-field port of MLM VPN's proven `buildPsiphonConfig` essentials:
 * production propagation channel, remote + obfuscated server-list URLs with
 * the official signature keys, Iran tactics (DeviceRegion=IR), alternate
 * non-intercepted DNS resolvers, diagnostic notices. The upstream-proxy
 * (chained) and LAN-sharing variants MLM layers on top are intentionally
 * out of scope for the first LionVPN integration.
 */
object PsiphonConfigBuilder {

    const val SOCKS_PORT = 10808

    // Official production endpoints for propagation channel iohq-waa4-q4dt
    // (same four hosts the official Psiphon Android client ships).
    private val RSL_URLS = listOf(
        Triple("https://s3.amazonaws.com/psiphon/web/iohq-waa4-q4dt/server_list_compressed", 0, false),
        Triple("https://www.gpallthingsnumberweather.com/web/iohq-waa4-q4dt/server_list_compressed", 2, true),
        Triple("https://www.storagejsstrategiesfabulous.com/web/iohq-waa4-q4dt/server_list_compressed", 2, true),
        Triple("https://www.diamondberlingamerplanet.com/web/iohq-waa4-q4dt/server_list_compressed", 2, true),
    )

    private val OSL_URLS = listOf(
        Triple("https://s3.amazonaws.com/psiphon/web/iohq-waa4-q4dt/osl", 0, false),
        Triple("https://www.gpallthingsnumberweather.com/web/iohq-waa4-q4dt/osl", 2, true),
        Triple("https://www.storagejsstrategiesfabulous.com/web/iohq-waa4-q4dt/osl", 2, true),
        Triple("https://www.diamondberlingamerplanet.com/web/iohq-waa4-q4dt/osl", 2, true),
    )

    private const val RSL_KEY =
        "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH" +
            "5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5" +
            "OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42Kcot" +
            "LFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6" +
            "/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7G" +
            "stZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00"
    private const val ENTRY_KEY = "sHuUVTWaRyh5pZwy4UguSgkwmBe0EHtJJkoF5WrxmvA="
    private const val EXCHANGE_KEY = "DpXzloJk1Hw6aSzmKKky0xcahsEHubch81Mi6K0XMlU="

    // Public resolvers on non-standard ports: the operator's UDP/53 hijack
    // answers with bogon addresses that Psiphon rightly refuses; these ports
    // are reached cleanly. Preferred list + probability 1.0 (MLM field fix).
    private val ALTERNATE_DNS = listOf(
        "208.67.222.222:5353",
        "9.9.9.9:9953",
        "208.67.220.220:5353",
    )

    private fun urlList(urls: List<Triple<String, Int, Boolean>>): JSONArray =
        JSONArray().apply {
            urls.forEach { (url, afterAttempts, skipVerify) ->
                put(
                    JSONObject()
                        .put("URL", Base64.encodeToString(url.toByteArray(Charsets.UTF_8), Base64.NO_WRAP))
                        .put("OnlyAfterAttempts", afterAttempts)
                        .put("SkipVerify", skipVerify),
                )
            }
        }

    /**
     * @param egressRegion "" = fastest; otherwise a Psiphon region code (e.g. "DE").
     * @param tunnelProtocol "" = all protocols (direct ladder); a single name pins it.
     */
    fun build(
        context: Context,
        socksPort: Int = SOCKS_PORT,
        egressRegion: String = "",
        tunnelProtocol: String = "",
        timeoutSeconds: Int = 120,
    ): String {
        val filesDir = context.applicationContext.filesDir
        val oslDir = File(filesDir, "psiphon_osl").apply { mkdirs() }
        val config = JSONObject().apply {
            put("PropagationChannelId", "FFFFFFFFFFFFFFFF")
            put("SponsorId", "1111111111111111")
            put("EgressRegion", egressRegion)
            put("EstablishTunnelTimeoutSeconds", timeoutSeconds)
            put("DataDirectory", filesDir.absolutePath)
            put("ClientVersion", "1")
            put("TunnelProtocol", tunnelProtocol)
            put("RemoteServerListURLs", urlList(RSL_URLS))
            put("RemoteServerListDownloadFilename", File(filesDir, "psiphon_remote_server_list").absolutePath)
            put("ObfuscatedServerListRootURLs", urlList(OSL_URLS))
            put("ObfuscatedServerListDownloadDirectory", oslDir.absolutePath)
            put("LocalSocksProxyPort", socksPort)
            put("RemoteServerListSignaturePublicKey", RSL_KEY)
            put("ServerEntrySignaturePublicKey", ENTRY_KEY)
            put("ExchangeObfuscationKey", EXCHANGE_KEY)
            put("EmitBytesTransferred", true)
            put("DeviceRegion", "IR")
            put("ConnectionWorkerPoolSize", 12)
            put("EmitDiagnosticNotices", true)
            put("EmitDiagnosticNetworkParameters", true)
            put("EmitServerAlerts", true)
            put("DNSResolverPreferredAlternateServers", JSONArray(ALTERNATE_DNS))
            put("DNSResolverPreferAlternateServerProbability", 1.0)
            put("DNSResolverAttemptsPerPreferredServer", 2)
        }
        return config.toString()
    }
}
