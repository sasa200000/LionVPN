import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class ConnectionSafetyContractTests(unittest.TestCase):
    def test_mozilla_direct_route_is_not_used_for_vpn_ping(self):
        service = (ROOT / 'app/src/main/java/io/aimobix/vpn/service/AimobixVpnService.kt').read_text()
        telemetry = (ROOT / 'app/src/main/java/io/aimobix/vpn/service/LiveTelemetryTracker.kt').read_text()
        self.assertIn('probeAppRoute = methodId != MozillaEngine.ID', service)
        self.assertIn('if (probeAppRoute && (tick == 1', telemetry)

    def test_ip_lookup_fails_closed_without_vpn_route(self):
        source = (ROOT / 'app/src/main/java/io/aimobix/vpn/data/PublicIpService.kt').read_text()
        root = (ROOT / 'app/src/main/java/io/aimobix/vpn/ui/AimobixRoot.kt').read_text()
        self.assertIn('if (requireVpn) null else RouteClient(client, null)', source)
        self.assertIn('requireVpn = vpnState.phase == ConnectionPhase.CONNECTED', root)

    def test_stop_does_not_pretend_native_cleanup_can_be_preempted(self):
        source = (ROOT / 'app/src/main/java/io/aimobix/vpn/service/AimobixVpnService.kt').read_text()
        self.assertIn('userStopInProgress.compareAndSet(false, true)', source)
        self.assertIn('VPN is still stopping; wait for cleanup before reconnecting', source)

    def test_failover_preserves_explicit_dns_and_ignores_intercepted_probe(self):
        source = (ROOT / 'app/src/main/java/io/aimobix/vpn/engine/core/DnsFailoverManager.kt').read_text()
        self.assertIn('currentCfg.mode != DnsMode.AUTO', source)
        self.assertIn('currentResult.error?.contains("Fake-IP"', source)

    def test_mozilla_does_not_claim_custom_dns_for_device_traffic(self):
        source = (ROOT / 'app/src/mozillaCore/java/io/aimobix/vpn/mozilla/MozillaEngine.kt').read_text()
        self.assertIn('supportsCustomIpDns = false', source)

    def test_slow_link_does_not_rotate_lantern_relays(self):
        source = (ROOT / 'app/src/lanternFull/java/io/aimobix/vpn/engine/lantern/RealLanternBridge.kt').read_text()
        callback = source.split('onSlowThroughput = {', 1)[1].split('},', 1)[0]
        self.assertNotIn('autoOptimize', callback)
        self.assertNotIn('restartVPN', callback)

    def test_dns_failover_rechecks_connection_generation_and_policy(self):
        service = (ROOT / 'app/src/main/java/io/aimobix/vpn/service/AimobixVpnService.kt').read_text()
        manager = (ROOT / 'app/src/main/java/io/aimobix/vpn/engine/core/DnsFailoverManager.kt').read_text()
        self.assertIn('shouldContinue = {', service)
        self.assertIn('startRequestGeneration == generationAtTrigger', service)
        self.assertGreaterEqual(manager.count('abortIfUserChangedDns()'), 3)

    def test_mozilla_does_not_claim_core_resolver_filters_tunnel(self):
        source = (ROOT / 'app/src/mozillaCore/java/io/aimobix/vpn/mozilla/MozillaEngine.kt').read_text()
        self.assertNotIn('AdBlock DNS enabled', source)
        self.assertIn('removeLegacyBlockingDns(context)', source)
        self.assertIn('servers.length() == 1 && servers.optString(0) == BLOCKING_DOH', source)

    def test_adblock_export_does_not_truncate_or_include_allowlisted_entries(self):
        source = (ROOT / 'app/src/main/java/io/aimobix/vpn/data/AdBlockRepository.kt').read_text()
        renderer = source.split('private fun buildSingBoxRuleSetBytes', 1)[1].split('fun shouldBlock', 1)[0]
        self.assertIn('count >= MAX_DOMAINS', renderer)
        self.assertIn('!isValidBlockDomain(d)', renderer)
        self.assertNotIn('65_000', renderer)
        self.assertIn('tmp.writeBytes(buildSingBoxRuleSetBytes(domains))', source)
        self.assertIn('okSources > 0 && errors.isNotEmpty()', source)

    def test_proton_mtu_uses_physical_network(self):
        source = (ROOT / 'app/src/main/java/io/aimobix/vpn/engine/proton/ProtonEngine.kt').read_text()
        compute = source.split('private fun computeMtu', 1)[1]
        self.assertIn('UnderlyingNetworkMonitor.bestPhysicalNetwork(context)', compute)

    def test_adblock_server_does_not_spin_after_restart(self):
        source = (ROOT / 'app/src/main/java/io/aimobix/vpn/engine/core/AdBlockRuleServer.kt').read_text()
        self.assertIn('serverSocket === socket && !socket.isClosed', source)
        self.assertIn('serverSocket !== socket || socket.isClosed', source)

    def test_custom_dns_does_not_reuse_wrong_cached_answers(self):
        source = (ROOT / 'app/src/main/java/io/aimobix/vpn/engine/core/GlobalDnsResolver.kt').read_text()
        self.assertNotIn('cache[cacheKey]', source)
        self.assertIn('socket.connect(addr, 53)', source)
        self.assertIn('DnsConfigHelper.isMatchingResponse(query, udpReply)', source)

    def test_explicit_lantern_dns_does_not_fall_back_to_system_dns(self):
        source = (ROOT / 'app/src/lanternFull/java/io/aimobix/vpn/engine/lantern/LanternPlatformAdapter.kt').read_text()
        self.assertEqual(source.count('GlobalDnsResolver.currentConfig().mode != DnsMode.AUTO'), 2)
        self.assertIn('ctx.errorCode(RCODE_SERVFAIL)', source)

    def test_lantern_adblock_patch_is_pinned_and_wired_into_build(self):
        patch = (ROOT / 'engine/patches/radiance-aimobix-adblock.patch').read_text()
        build = (ROOT / 'scripts/build-lantern-aar.sh').read_text()
        workflow = (ROOT / '.github/workflows/ci-build.yml').read_text()
        bridge = (ROOT / 'app/src/lanternFull/java/io/aimobix/vpn/engine/lantern/RealLanternBridge.kt').read_text()
        self.assertIn('withAimobixAdBlock(bOptions.AdBlock, bOptions.BasePath)', patch)
        self.assertIn('u.Hostname() != "127.0.0.1"', patch)
        self.assertIn('slices.Insert(opts.Route.Rules, adBlockInsertIndex, rule)', patch)
        self.assertIn('TestAimobixAdBlockPrecedesSplitTunnel', patch)
        self.assertIn('26fd68e1b6ba456ec7e4e7714f168d02faf48483', build)
        self.assertIn('radiance-aimobix-adblock.patch', workflow)
        self.assertIn('aimobix-adblock-url', bridge)
        self.assertIn('AdBlockRepository.ruleSetVersion()', bridge)

    def test_mozilla_dns_adblock_is_on_client_data_path(self):
        patch = (ROOT / 'engine/patches/mozilla-aimobix-adblock.patch').read_text()
        workflow = (ROOT / '.github/workflows/ci-build.yml').read_text()
        engine = (ROOT / 'app/src/mozillaCore/java/io/aimobix/vpn/mozilla/MozillaEngine.kt').read_text()
        self.assertIn('o.exchange = aimobixExchange(aimobixUpstreamDNS(o, names.Exchange))', patch)
        self.assertGreaterEqual(patch.count('aimobixBlocks.Load()'), 2)
        self.assertIn('TestAimobixDNSBlock', patch)
        self.assertIn('mozilla-aimobix-adblock.patch', workflow)
        self.assertIn('setAimobixAdBlock(blocklistPath, policy.blockAds)', engine)
        self.assertIn('setAimobixAdBlock("", false)', engine)

    def test_offline_app_picker_cancellation_and_lazy_rendering(self):
        screen = (ROOT / 'app/src/main/java/io/aimobix/vpn/ui/screens/SettingsScreen.kt').read_text()
        repo = (ROOT / 'app/src/main/java/io/aimobix/vpn/data/InstalledAppsRepository.kt').read_text()
        effect = screen.split('LaunchedEffect(secSplit, appReloadVersion)', 1)[1].split('LaunchedEffect(secLogs)', 1)[0]
        self.assertIn('finally', effect)
        self.assertIn('appLoadEpoch.get() == loadEpoch', effect)
        self.assertIn('forceReload = true', effect)
        self.assertIn('LazyColumn(', screen)
        self.assertIn('items(filtered, key = { it.packageName })', screen)
        self.assertIn('withContext(Dispatchers.IO)', repo)
        self.assertIn('queryIntentActivities', repo)
        self.assertNotIn('OkHttp', repo)
        self.assertNotIn('getOrDefault(emptyList())', repo)

    def test_mozilla_mapped_dns_targets_filtered_before_routing(self):
        patch = (ROOT / 'engine/patches/mozilla-aimobix-adblock.patch').read_text()
        tcp = patch.split('func (o *RoutedOpener) OpenTunnelForClient', 1)[1].split('diff --git', 1)[0]
        udp = patch.split('diff --git a/core/internal/proxy/udp.go', 1)[1].split('diff --git', 1)[0]
        self.assertIn('aimobixHostBlocked(host)', tcp)
        self.assertIn('aimobixHostBlocked(host)', udp)
        self.assertIn('TestAimobixBlocksMappedDNSHostBeforeRouting', patch)

    def test_dns_responses_check_questions_and_limit_doh_body(self):
        helper = (ROOT / 'app/src/main/java/io/aimobix/vpn/engine/core/DnsConfigHelper.kt').read_text()
        resolver = (ROOT / 'app/src/main/java/io/aimobix/vpn/engine/core/GlobalDnsResolver.kt').read_text()
        self.assertIn('queryQuestions == responseQuestions', helper)
        self.assertIn('target >= at', helper)
        self.assertIn('output.size() + count > 65535', resolver)
        self.assertIn('.followRedirects(false)', resolver)

    def test_tor_probe_connects_only_to_numeric_loopback_socks(self):
        probe = (ROOT / 'app/src/main/java/io/aimobix/vpn/engine/tor/TorSocksProbe.kt').read_text()
        self.assertIn('InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))', probe)
        self.assertNotIn('InetAddress.getByName', probe)
        self.assertIn('output.write(byteArrayOf(5, 1, 0, 3, name.size.toByte()))', probe)
        self.assertIn('params.endpointIdentificationAlgorithm = "HTTPS"', probe)
        self.assertIn('plain.close()', probe)

    def test_tor_config_does_not_fall_back_when_transport_is_missing(self):
        source = (ROOT / 'app/src/main/java/io/aimobix/vpn/engine/tor/TorClientConfig.kt').read_text()
        self.assertIn('require(port != null && port in 1..65535)', source)
        self.assertIn('ClientTransportPlugin $name socks5 127.0.0.1:$port', source)
        self.assertIn('require(bridges.isNotEmpty())', source)

    def test_tor_catalog_bundles_offline_defaults_and_explicit_sources(self):
        import json
        asset = json.loads((ROOT / 'app/src/main/assets/tor/builtin-bridges.json').read_text())
        for mode in ('obfs4', 'snowflake', 'meek', 'dnstt'):
            self.assertTrue(asset.get(mode), mode)
        source = (ROOT / 'app/src/main/java/io/aimobix/vpn/engine/tor/TorBridgeCatalog.kt').read_text()
        self.assertIn('bridges.torproject.org/moat/circumvention/builtin', source)
        self.assertIn('guardianproject/orbot-android/master/app/src/main/assets/builtin-bridges.json', source)
        self.assertIn('if (success == 0) return@withLock RefreshResult(current, 0)', source)
        self.assertIn('TorBridgeLines.parse(line)', source)
        self.assertIn('continuation.invokeOnCancellation { call.cancel() }', source)
        self.assertIn('call.enqueue(object : Callback', source)

    def test_session_expiry_disconnects_tunnel_automatically(self):
        clock = (ROOT / 'app/src/main/java/io/aimobix/vpn/ui/components/SessionClock.kt').read_text()
        service = (ROOT / 'app/src/main/java/io/aimobix/vpn/service/AimobixVpnService.kt').read_text()
        # Clock fires the expiry hook exactly once when the budget hits zero.
        self.assertIn('var onTimeExpired: (() -> Unit)? = null', clock)
        self.assertIn('if (!expiryNotified)', clock)
        self.assertIn('runCatching { onTimeExpired?.invoke() }', clock)
        # A reward rearms the latch.
        self.assertIn('expiryNotified = false', clock)
        # The VPN service (not the UI) disconnects the tunnel on expiry, so
        # the cutoff works even with no screen open.
        self.assertIn('SessionClock.onTimeExpired = {', service)
        self.assertIn('Session time expired - disconnecting automatically', service)
        self.assertIn('stopTunnel(stopServiceAfter = true)', service)

    def test_xray_method_is_isolated_and_honest(self):
        registry = (ROOT / 'app/src/main/java/io/aimobix/vpn/engine/MethodRegistry.kt').read_text()
        self.assertIn('XrayEngine()', registry)
        manifest = (ROOT / 'app/src/main/AndroidManifest.xml').read_text()
        self.assertIn('XrayTunnelService', manifest)
        self.assertIn('android:process=":xray"', manifest)
        build = (ROOT / 'app/build.gradle.kts').read_text()
        self.assertIn('XRAY_CORE_BUNDLED', build)
        self.assertIn('libv2ray-shaded.aar', build)
        self.assertIn('src/xrayFull/java', build)
        self.assertIn('src/xrayPreview/java', build)
        engine = (ROOT / 'app/src/xrayFull/java/io/aimobix/vpn/engine/xray/XrayEngine.kt').read_text()
        self.assertIn('BuildConfig.XRAY_CORE_BUNDLED', engine)
        self.assertIn('XrayTunnelService.start(', engine)
        service = (ROOT / 'app/src/main/java/io/aimobix/vpn/service/XrayTunnelService.kt').read_text()
        self.assertIn('class XrayTunnelService : VpnService()', service)
        # Core API is reached by reflection on the shaded xr.* classes so the
        # preview build compiles without the AAR.
        self.assertIn('xr.Libv2ray', service)
        self.assertIn('startLoop', service)
        self.assertIn('measureOutboundDelay', service)
        parser = (ROOT / 'app/src/main/java/io/aimobix/vpn/engine/xray/XrayLinkParser.kt').read_text()
        for scheme in ('vmess', 'vless', 'trojan', 'shadowsocks', 'hysteria2', 'wireguard'):
            self.assertIn(f'"{scheme}"', parser)
        config = (ROOT / 'app/src/main/java/io/aimobix/vpn/engine/xray/XrayConfigBuilder.kt').read_text()
        self.assertIn('fun outboundOf', config)
        self.assertIn('realitySettings', config)
        self.assertIn('salamander', config)
        store = (ROOT / 'app/src/main/java/io/aimobix/vpn/engine/xray/XrayStore.kt').read_text()
        self.assertIn('DicodeConfigChecker', store)
        self.assertIn('Serverless-for-Iran', store)
        shade = (ROOT / 'scripts/shade-libv2ray.py').read_text()
        self.assertIn('libxrgjni', shade)
        self.assertIn('NEW_JNI_PREFIX', shade)
        self.assertIn('SHADE_SUFFIX', shade)
        workflow = (ROOT / '.github/workflows/ci-build.yml').read_text()
        self.assertIn('LIBV2RAY_SHA256', workflow)
        self.assertIn('shade-libv2ray.py', workflow)
        self.assertIn('libv2ray-shaded.aar', workflow)

    def test_psiphon_method_is_isolated_and_honest(self):
        registry = (ROOT / 'app/src/main/java/io/aimobix/vpn/engine/MethodRegistry.kt').read_text()
        self.assertIn('PsiphonEngine()', registry)
        manifest = (ROOT / 'app/src/main/AndroidManifest.xml').read_text()
        self.assertIn('PsiphonTunnelService', manifest)
        self.assertIn('android:process=":psiphon"', manifest)
        build = (ROOT / 'app/build.gradle.kts').read_text()
        self.assertIn('PSIPHON_CORE_BUNDLED', build)
        self.assertIn('ca.psiphon-shaded.aar', build)
        self.assertIn('src/psiphonFull/java', build)
        self.assertIn('src/psiphonPreview/java', build)
        engine = (ROOT / 'app/src/psiphonFull/java/io/aimobix/vpn/engine/psiphon/PsiphonEngine.kt').read_text()
        self.assertIn('BuildConfig.PSIPHON_CORE_BUNDLED', engine)
        service = (ROOT / 'app/src/main/java/io/aimobix/vpn/service/PsiphonTunnelService.kt').read_text()
        self.assertIn('class PsiphonTunnelService : VpnService(), PsiphonTunnel.HostService', service)
        self.assertIn('override fun getPsiphonConfig()', service)
        self.assertIn('override fun getContext()', service)
        self.assertIn('override fun onListeningSocksProxyPort', service)
        self.assertIn('Tun2Socks.start(', service)
        config = (ROOT / 'app/src/main/java/io/aimobix/vpn/engine/psiphon/PsiphonConfigBuilder.kt').read_text()
        self.assertIn('RemoteServerListURLs', config)
        self.assertIn('DeviceRegion', config)
        self.assertIn('DNSResolverPreferredAlternateServers', config)
        workflow = (ROOT / '.github/workflows/ci-build.yml').read_text()
        self.assertIn('PSIPHON_SHA256', workflow)
        self.assertIn('SHADE_SUFFIX=pg', workflow)
        self.assertIn('ca.psiphon-shaded.aar', workflow)

    def test_aether_and_windscribe_methods_are_isolated_and_honest(self):
        registry = (ROOT / 'app/src/main/java/io/aimobix/vpn/engine/MethodRegistry.kt').read_text()
        self.assertIn('AetherEngine()', registry)
        self.assertIn('WindscribeEngine()', registry)
        manifest = (ROOT / 'app/src/main/AndroidManifest.xml').read_text()
        self.assertIn('AetherTunnelService', manifest)
        self.assertIn('android:process=":aether"', manifest)
        self.assertIn('WindscribeTunnelService', manifest)
        self.assertIn('android:process=":windscribe"', manifest)
        build = (ROOT / 'app/build.gradle.kts').read_text()
        self.assertIn('AETHER_CORE_BUNDLED', build)
        self.assertIn('WINDSCRIBE_CORE_BUNDLED', build)
        self.assertIn('src/aetherFull/java', build)
        self.assertIn('src/windscribeFull/java', build)
        aether_svc = (ROOT / 'app/src/main/java/io/aimobix/vpn/service/AetherTunnelService.kt').read_text()
        self.assertIn('libaether.so', aether_svc)
        self.assertIn('Tun2Socks.start(', aether_svc)
        aether_opts = (ROOT / 'app/src/main/java/io/aimobix/vpn/engine/aether/AetherOptions.kt').read_text()
        self.assertIn('AETHER_MASQUE_HTTP2', aether_opts)
        self.assertIn('AETHER_WG_STALE_SECS', aether_opts)
        ws_svc = (ROOT / 'app/src/main/java/io/aimobix/vpn/service/WindscribeTunnelService.kt').read_text()
        self.assertIn('class WindscribeTunnelService : VpnService()', ws_svc)
        self.assertIn('GoBackend', ws_svc)
        ws_engine = (ROOT / 'app/src/windscribeFull/java/io/aimobix/vpn/engine/windscribe/WindscribeEngine.kt').read_text()
        self.assertIn('authTokenLogin', ws_engine)
        self.assertIn('serverCredentials', ws_engine)
        self.assertIn('serverConfigs', ws_engine)
        workflow = (ROOT / '.github/workflows/ci-build.yml').read_text()
        self.assertIn('AETHER_ARM64_SHA256', workflow)
        self.assertIn('WINDSCRIBE_SHA256', workflow)
        self.assertIn('libaether.so', workflow)
        self.assertIn('wsnet.aar', workflow)

    def test_each_push_creates_distinct_draft_without_deleting_release(self):
        workflow = (ROOT / '.github/workflows/ci-build.yml').read_text()
        self.assertIn('TAG="v1.0.0-draft-${Vc}"', workflow)
        self.assertNotIn('gh release delete "${TAG}"', workflow)

    def test_engine_intent_handlers_use_real_extra_keys_and_safe_receivers(self):
        # Regression guard (CI runs 51622819390 / 51632843606): the Xray fix
        # script corrupted `intent?.getStringArrayExtra(EXTRA_EXCLUDED)` into
        # `getStringArrayExtra(StringArray)` in the Psiphon/Aether services,
        # and the Psiphon AAR manifest broke the merger on fullBackupContent.
        for name in ('PsiphonTunnelService.kt', 'AetherTunnelService.kt', 'XrayTunnelService.kt'):
            src = (ROOT / f'app/src/main/java/io/aimobix/vpn/service/{name}').read_text()
            self.assertNotIn('getStringArrayExtra(StringArray)', src, name)
            self.assertIn('getStringArrayExtra(EXTRA_EXCLUDED)', src, name)
            self.assertNotRegex(src, r'intent\?get', name)
        manifest = (ROOT / 'app/src/main/AndroidManifest.xml').read_text()
        self.assertIn('tools:replace="android:fullBackupContent"', manifest)


if __name__ == '__main__':
    unittest.main()
