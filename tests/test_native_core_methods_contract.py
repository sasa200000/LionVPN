import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class NativeCoreMethodsContractTests(unittest.TestCase):
    """Contract for the two native-binary methods (sing-box, Mihomo)."""

    def read(self, rel):
        return (ROOT / rel).read_text()

    def test_engines_and_services_share_the_same_broadcast_channels(self):
        channels = self.read('app/src/main/java/io/aimobix/vpn/engine/core/NativeCoreChannels.kt')
        for name in ('SINGBOX_STATE', 'SINGBOX_PROBE', 'MIHOMO_STATE', 'MIHOMO_PROBE'):
            self.assertIn(name, channels)
        for path, prefix in (
            ('app/src/singboxFull/java/io/aimobix/vpn/engine/singbox/SingBoxEngine.kt', 'SINGBOX'),
            ('app/src/mihomoFull/java/io/aimobix/vpn/engine/mihomo/MihomoEngine.kt', 'MIHOMO'),
        ):
            src = self.read(path)
            self.assertIn(f'NativeCoreChannels.{prefix}_STATE', src)
            self.assertIn(f'NativeCoreChannels.{prefix}_PROBE', src)
        base = self.read('app/src/main/java/io/aimobix/vpn/service/NativeCoreTunnelService.kt')
        self.assertIn('protected open val broadcastStateAction', base)
        self.assertIn('Intent(broadcastStateAction)', base)

    def test_both_engines_are_registered(self):
        registry = self.read('app/src/main/java/io/aimobix/vpn/engine/MethodRegistry.kt')
        self.assertIn('SingBoxEngine()', registry)
        self.assertIn('MihomoEngine()', registry)
        self.assertIn('import io.aimobix.vpn.engine.singbox.SingBoxEngine', registry)
        self.assertIn('import io.aimobix.vpn.engine.mihomo.MihomoEngine', registry)

    def test_services_live_in_isolated_processes(self):
        manifest = self.read('app/src/main/AndroidManifest.xml')
        self.assertIn('android:name=".service.SingBoxTunnelService"', manifest)
        self.assertIn('android:process=":singbox"', manifest)
        self.assertIn('android:name=".service.MihomoTunnelService"', manifest)
        self.assertIn('android:process=":mihomo"', manifest)
        for svc in ('SingBoxTunnelService', 'MihomoTunnelService'):
            block = manifest.split(f'android:name=".service.{svc}"', 1)[1].split('/>', 1)[0]
            self.assertIn('BIND_VPN_SERVICE', block)

    def test_dual_build_variants_exist_and_gradle_wires_them(self):
        self.assertTrue((ROOT / 'app/src/singboxFull/java/io/aimobix/vpn/engine/singbox/SingBoxEngine.kt').is_file())
        self.assertTrue((ROOT / 'app/src/singboxPreview/java/io/aimobix/vpn/engine/singbox/SingBoxEngine.kt').is_file())
        self.assertTrue((ROOT / 'app/src/mihomoFull/java/io/aimobix/vpn/engine/mihomo/MihomoEngine.kt').is_file())
        self.assertTrue((ROOT / 'app/src/mihomoPreview/java/io/aimobix/vpn/engine/mihomo/MihomoEngine.kt').is_file())
        gradle = self.read('app/build.gradle.kts')
        self.assertIn('SINGBOX_CORE_BUNDLED', gradle)
        self.assertIn('MIHOMO_CORE_BUNDLED', gradle)
        self.assertIn('src/singboxFull/java', gradle)
        self.assertIn('src/singboxPreview/java', gradle)
        self.assertIn('src/mihomoFull/java', gradle)
        self.assertIn('src/mihomoPreview/java', gradle)

    def test_preview_stubs_report_unavailable(self):
        for path, marker in (
            ('app/src/singboxPreview/java/io/aimobix/vpn/engine/singbox/SingBoxEngine.kt', 'libsingbox.so'),
            ('app/src/mihomoPreview/java/io/aimobix/vpn/engine/mihomo/MihomoEngine.kt', 'libmihomo.so'),
        ):
            src = self.read(path)
            self.assertIn('isAvailable = false', src)
            self.assertIn('override val isCoreBundled: Boolean = false', src)
            self.assertIn(marker, src)

    def test_ci_pins_every_binary_by_sha256(self):
        ci = self.read('.github/workflows/ci-build.yml')
        for name in (
            'SINGBOX_ARM64_SHA256',
            'SINGBOX_ARMV7_SHA256',
            'MIHOMO_ARM64_SHA256',
            'MIHOMO_ARMV7_SHA256',
        ):
            self.assertIn(name, ci)
        for sha in re.findall(r'_SHA256: "([0-9a-f]{64})"', ci):
            self.assertEqual(64, len(sha))
        self.assertIn('libsingbox.so', ci)
        self.assertIn('libmihomo.so', ci)
        self.assertIn('sha256sum -c -', ci)
        self.assertIn('sing-box-1.14.11-android-arm64.tar.gz', ci)
        # Exact upstream asset names (with the "-v" separator before the
        # version); the repo moved from MetaCubeX/Clash.Meta to MetaCubeX/mihomo.
        self.assertIn('mihomo-android-arm64-v8-v1.19.36.gz', ci)
        self.assertIn('mihomo-android-armv7-v1.19.36.gz', ci)
        self.assertIn('MetaCubeX/mihomo/releases', ci)
        self.assertNotIn('MetaCubeX/Clash.Meta/releases', ci)

    def test_tunnel_services_run_the_official_binaries(self):
        singbox = self.read('app/src/main/java/io/aimobix/vpn/service/SingBoxTunnelService.kt')
        self.assertIn('"libsingbox.so"', singbox)
        self.assertIn('listOf("run", "-D", dataDir, "-c", configPath)', singbox)
        self.assertIn('socksPort: Int = 20812', singbox)
        self.assertIn('SINGBOX_STATE', singbox)
        mihomo = self.read('app/src/main/java/io/aimobix/vpn/service/MihomoTunnelService.kt')
        self.assertIn('"libmihomo.so"', mihomo)
        self.assertIn('listOf("-d", dataDir, "-f", configPath)', mihomo)
        self.assertIn('"-t", "-f", configPath', mihomo)
        self.assertIn('socksPort: Int = 20813', mihomo)
        self.assertIn('MIHOMO_STATE', mihomo)

    def test_tun_is_only_established_after_the_core_answers(self):
        base = self.read('app/src/main/java/io/aimobix/vpn/service/NativeCoreTunnelService.kt')
        # Readiness (SOCKS greeting) must be checked before Builder().establish().
        self.assertLess(base.index('waitForSocksReady(proc'), base.index('builder.establish()'))
        self.assertIn('socksReady()', base)
        self.assertIn('Tun2Socks.start(hevFile.absolutePath, descriptor)', base)
        self.assertIn('startForegroundService', base)
        self.assertIn('FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED', base)

    def test_method_settings_panel_is_wired_for_both_methods(self):
        sheet = self.read('app/src/main/java/io/aimobix/vpn/ui/components/MethodSettingsSheet.kt')
        self.assertIn('activeMethod.id == "singbox"', sheet)
        self.assertIn('activeMethod.id == "mihomo"', sheet)
        self.assertIn('NativeCoreSettingsPanel', sheet)
        panel = self.read('app/src/main/java/io/aimobix/vpn/ui/components/NativeCoreSettingsPanel.kt')
        self.assertIn('store.setUserLinks', panel)
        self.assertIn('XrayLinkParser.parse', panel)

    def test_unit_tests_cover_both_builders(self):
        test = self.read('app/src/test/java/io/aimobix/vpn/NativeCoreConfigBuilderTest.kt')
        self.assertIn('SingBoxConfigBuilder', test)
        self.assertIn('MihomoConfigBuilder', test)
        self.assertIn('endpoints', test)
        self.assertIn('wireguard', test.lower())


if __name__ == '__main__':
    unittest.main()
