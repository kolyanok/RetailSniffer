#!/usr/bin/env python3
"""Controller regressions using fake apps and mocked discovery; no live sockets."""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import plistlib
import sys
import tempfile
import unittest
from unittest.mock import patch

PACKAGE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('retail_controller_tested', PACKAGE / 'sniffer.py')
sniffer = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = sniffer
spec.loader.exec_module(sniffer)


class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='retail-controller-test-')
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        self.app = root / 'Fake.app'
        self.executable = self.app / 'Contents/MacOS/World of Warcraft'
        self.executable.parent.mkdir(parents=True)
        self.executable.write_bytes(b'diagnostic-test-executable')
        self.plist = self.app / 'Contents/Info.plist'
        self.write_version(sniffer.BUILD)
        self.package = root / 'package'
        self.package.mkdir()
        profile = {
            'universal_sha256': hashlib.sha256(b'original-test-executable').hexdigest(),
            'diagnostic_executable_sha256': hashlib.sha256(b'diagnostic-test-executable').hexdigest(),
        }
        (self.package / 'profile.json').write_text(json.dumps(profile))
        self.package_patch = patch.object(sniffer, 'PACKAGE', self.package)
        self.package_patch.start()
        self.addCleanup(self.package_patch.stop)
        self.socket_patch = patch.object(sniffer, 'request', side_effect=AssertionError('No live socket calls'))
        self.socket_patch.start()
        self.addCleanup(self.socket_patch.stop)
        self.endpoint = sniffer.Endpoint(Path('/unused-test.sock'), 4321,
            {'ok': True, 'ready': True, 'recording': True, 'packets': 7})

    def write_version(self, build):
        self.plist.write_bytes(plistlib.dumps({'CFBundleVersion': f'12.1.7.{build}'}))

    def replace_executable(self, content):
        replacement = self.executable.with_suffix('.replacement')
        replacement.write_bytes(content)
        replacement.replace(self.executable)

    def run_main(self, *arguments):
        with patch.object(sniffer.sys, 'platform', 'darwin'), \
                patch.object(sniffer.platform, 'machine', return_value='arm64'), \
                contextlib.redirect_stdout(io.StringIO()):
            return sniffer.main(['--client-app', str(self.app), '--locale', 'enUS', *arguments])

    def test_original_start_fails_before_endpoint_discovery(self):
        self.replace_executable(b'original-test-executable')
        with patch.object(sniffer, 'discover') as discover, \
                patch.object(sniffer, 'choose_endpoint') as choose, \
                patch.object(sniffer, 'record') as record:
            with self.assertRaisesRegex(RuntimeError, 'restored the original executable'):
                self.run_main()
        discover.assert_not_called()
        choose.assert_not_called()
        record.assert_not_called()

    def test_stop_does_not_validate_replaced_application(self):
        self.replace_executable(b'unrecognized-updated-executable')
        with patch.object(sniffer, 'validate_client') as validate, \
                patch.object(sniffer, 'diagnostic_client_guard') as guard, \
                patch.object(sniffer, 'choose_endpoint', return_value=self.endpoint) as choose, \
                patch.object(sniffer, 'stop_recording', return_value={'packets': 7}) as stop:
            self.assertEqual(self.run_main('--stop', '--pid', '4321'), 0)
        validate.assert_not_called()
        guard.assert_not_called()
        choose.assert_called_once_with(4321, wait_seconds=sniffer.SOCKET_TIMEOUT)
        stop.assert_called_once_with(self.endpoint)

    def test_unchanged_client_is_hashed_once(self):
        with patch.object(sniffer, 'validate_client', wraps=sniffer.validate_client) as validate:
            guard = sniffer.diagnostic_client_guard(self.app)
            for _ in range(5):
                guard()
        self.assertEqual(validate.call_count, 1)

    def test_atomic_replacement_during_wait_fails_without_twenty_second_timeout(self):
        guard = sniffer.diagnostic_client_guard(self.app)
        clock = [0.0]

        def discover(*args, **kwargs):
            self.replace_executable(b'original-test-executable')
            return []

        with patch.object(sniffer, 'discover', side_effect=discover) as discovery, \
                patch.object(sniffer.time, 'monotonic', side_effect=lambda: clock[0]), \
                patch.object(sniffer.time, 'sleep', side_effect=lambda delay: clock.__setitem__(0, clock[0] + delay)):
            with self.assertRaisesRegex(RuntimeError, 'changed while waiting.*restored the original'):
                sniffer.choose_endpoint(wait_seconds=20, check_client=guard)
        self.assertEqual(discovery.call_count, 1)
        self.assertLessEqual(clock[0], 0.5)

    def test_replacement_while_discovery_returns_ready_is_also_rejected(self):
        guard = sniffer.diagnostic_client_guard(self.app)

        def discover(*args, **kwargs):
            self.replace_executable(b'original-test-executable')
            return [self.endpoint]

        with patch.object(sniffer, 'discover', side_effect=discover):
            with self.assertRaisesRegex(RuntimeError, 'changed while waiting.*restored the original'):
                sniffer.choose_endpoint(check_client=guard)

    def test_replacement_during_initial_validation_is_rejected(self):
        validate = sniffer.validate_client

        def replace_while_validating(app):
            result = validate(app)
            self.replace_executable(b'original-test-executable')
            return result

        with patch.object(sniffer, 'validate_client', side_effect=replace_while_validating):
            with self.assertRaisesRegex(RuntimeError, 'changed while its files were being checked'):
                sniffer.diagnostic_client_guard(self.app)

    def test_changed_bundle_build_is_revalidated(self):
        guard = sniffer.diagnostic_client_guard(self.app)
        self.write_version(sniffer.BUILD + 1)
        with self.assertRaisesRegex(RuntimeError, 'changed while waiting.*Expected'):
            guard()


if __name__ == '__main__':
    unittest.main()
