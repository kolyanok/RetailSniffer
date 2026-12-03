#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Control packet recording in a running diagnostic WoW Retail client."""

import argparse
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import socket
import stat
import subprocess
import sys
import time
import uuid

PACKAGE = Path(__file__).resolve().parent
DEFAULT_APP = Path('/Applications/World of Warcraft/_retail_/World of Warcraft.app')
BUILD = 71263
SOCKET_TIMEOUT = 2.0
MAX_RESPONSE = 8192
MAX_REQUEST = 4096
WAIT_SECONDS = 20.0


@dataclass(frozen=True)
class Endpoint:
    path: Path
    pid: int
    status: dict


class CommandRejected(RuntimeError):
    pass


def socket_directory():
    return Path('/tmp') / f'retail-sniffer-{os.getuid()}'


def validate_reply(reply, expected_pid):
    if not isinstance(reply, dict):
        raise RuntimeError('The diagnostic client returned an invalid status.')
    if any(type(reply.get(key)) is not bool for key in ('ok', 'ready', 'recording')):
        raise RuntimeError('The diagnostic status has invalid state fields.')
    if type(reply.get('build')) is not int or reply['build'] != BUILD:
        raise RuntimeError('The diagnostic client has a different build.')
    if type(reply.get('pid')) is not int or reply['pid'] != expected_pid:
        raise RuntimeError('The diagnostic client returned a different process ID.')
    if type(reply.get('packets')) is not int or not 0 <= reply['packets'] <= 0xFFFFFFFFFFFFFFFF:
        raise RuntimeError('The diagnostic status has an invalid packet count.')
    if 'error' in reply and not isinstance(reply['error'], str):
        raise RuntimeError('The diagnostic status has an invalid error message.')
    return reply


def request(path, pid, message, *, require_ok=True, timeout=SOCKET_TIMEOUT):
    payload = message.encode('utf-8')
    if len(payload) > MAX_REQUEST:
        raise RuntimeError('The control request is too long.')
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        deadline = time.monotonic() + timeout
        connection.settimeout(timeout)
        connection.connect(str(path))
        connection.settimeout(max(0.001, deadline - time.monotonic()))
        connection.sendall(payload)
        response = bytearray()
        while b'\n' not in response:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise socket.timeout('The diagnostic client reply timed out.')
            connection.settimeout(remaining)
            block = connection.recv(min(1024, MAX_RESPONSE + 1 - len(response)))
            if not block:
                raise RuntimeError('The diagnostic client closed an incomplete reply.')
            response.extend(block)
            if len(response) > MAX_RESPONSE:
                raise RuntimeError('The diagnostic client reply is too long.')
        try:
            reply = json.loads(response.split(b'\n', 1)[0].decode('utf-8'))
        except (UnicodeError, json.JSONDecodeError) as error:
            raise RuntimeError('The diagnostic client returned invalid JSON.') from error
    reply = validate_reply(reply, pid)
    if require_ok and not reply['ok']:
        raise CommandRejected(reply.get('error') or 'The diagnostic client rejected the command.')
    return reply


def discover(pid=None, *, deadline=None):
    directory = socket_directory()
    try:
        metadata = directory.lstat()
    except FileNotFoundError:
        return []
    if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) & 0o077):
        raise RuntimeError(f'The control directory must be owned by you with mode 0700: {directory}')
    endpoints = []
    for path in sorted(directory.glob(f'{BUILD}-*.sock')):
        if deadline is not None and time.monotonic() >= deadline:
            break
        match = re.fullmatch(rf'{BUILD}-([1-9][0-9]*)\.sock', path.name)
        if not match:
            continue
        candidate_pid = int(match.group(1))
        if candidate_pid > 0x7FFFFFFF or (pid is not None and candidate_pid != pid):
            continue
        try:
            metadata = path.lstat()
            if not stat.S_ISSOCK(metadata.st_mode) or metadata.st_uid != os.getuid():
                continue
            timeout = SOCKET_TIMEOUT
            if deadline is not None:
                timeout = min(timeout, max(0.01, deadline - time.monotonic()))
            status = request(path, candidate_pid, 'STATUS\n', require_ok=False, timeout=timeout)
            endpoints.append(Endpoint(path, candidate_pid, status))
        except PermissionError as error:
            raise RuntimeError(f'Cannot access the local capture socket: {error}') from error
        except (OSError, RuntimeError):
            # A terminated client can leave an unreachable socket behind.
            continue
    return endpoints


def choose_endpoint(pid=None, *, wait_seconds=WAIT_SECONDS, check_client=None):
    deadline = time.monotonic() + wait_seconds
    observed_statuses = {}
    while True:
        if check_client is not None:
            check_client()
        last_statuses = discover(pid, deadline=deadline)
        observed_statuses.update((endpoint.pid, endpoint) for endpoint in last_statuses)
        ready = [endpoint for endpoint in last_statuses
                 if endpoint.status['ok'] and endpoint.status['ready']]
        if len(ready) == 1:
            if check_client is not None:
                check_client()
            return ready[0]
        if len(ready) > 1:
            choices = ', '.join(str(endpoint.pid) for endpoint in ready)
            raise RuntimeError(f'Several diagnostic clients are ready ({choices}). Select one with --pid PID.')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(0.5, remaining))
    detail = '; '.join(endpoint.status.get('error', 'capture hooks are not ready')
                       for endpoint in observed_statuses.values())
    selected = f' with PID {pid}' if pid is not None else ''
    message = (f'No ready diagnostic WoW Retail {BUILD} client{selected} was found. '
               'Keep Battle.net open and launch the installed diagnostic game with Play, '
               'then run this command again.')
    if detail:
        message += ' ' + detail
    raise RuntimeError(message)


def infer_locale(app):
    try:
        with (app.parent / 'WTF/Config.wtf').open('r', encoding='utf-8', errors='replace') as stream:
            text = stream.read(1024 * 1024)
    except OSError:
        return 'enUS'
    match = re.search(r'^SET\s+(?:textLocale|locale)\s+"([A-Za-z]{4})"', text, re.MULTILINE)
    return match.group(1) if match else 'enUS'


def validate_locale(locale):
    if not re.fullmatch(r'[A-Za-z]{4}', locale):
        raise ValueError('Locale requires four ASCII letters, for example enUS or ruRU.')
    return locale


def run(command):
    result = subprocess.run(command, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or f'{command[0]} failed')
    return result.stdout


def build():
    sources = [PACKAGE / 'src' / name for name in
               ('capture.c', 'pkt_writer.c', 'arm64_hook.c', 'gateway.S')]
    library = PACKAGE / 'RetailSniffer.dylib'
    run(['/usr/bin/clang', '-arch', 'arm64', '-dynamiclib', '-O2', '-std=c11',
         '-Wall', '-Wextra', '-Werror', '-pthread', '-mmacosx-version-min=14.0',
         '-framework', 'CoreFoundation',
         '-Wl,-install_name,@rpath/RetailSniffer.dylib',
         *map(str, sources), '-o', str(library)])
    run(['/usr/bin/codesign', '--force', '--sign', '-', str(library)])
    print(f'Built {library}', flush=True)


def validate_client(app):
    profile = json.loads((PACKAGE / 'profile.json').read_text())
    with (app / 'Contents/Info.plist').open('rb') as stream:
        info = plistlib.load(stream)
    if info.get('CFBundleVersion') != f'12.1.7.{BUILD}':
        raise RuntimeError(f"Expected 12.1.7.{BUILD}, found {info.get('CFBundleVersion')}")
    digest = hashlib.sha256()
    with (app / 'Contents/MacOS/World of Warcraft').open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    allowed = {profile['universal_sha256']}
    if profile.get('diagnostic_executable_sha256'):
        allowed.add(profile['diagnostic_executable_sha256'])
    if digest.hexdigest() not in allowed:
        raise RuntimeError(f'The executable differs from the researched {BUILD} client.')
    return digest.hexdigest() == profile.get('diagnostic_executable_sha256')


def client_fingerprint(app):
    paths = (app / 'Contents/Info.plist', app / 'Contents/MacOS/World of Warcraft')
    result = []
    for path in paths:
        metadata = path.stat()
        result.append((metadata.st_dev, metadata.st_ino, metadata.st_size,
                       metadata.st_mtime_ns, metadata.st_ctime_ns))
    return tuple(result)


def require_diagnostic_client(app):
    before = client_fingerprint(app)
    diagnostic = validate_client(app)
    after = client_fingerprint(app)
    if before != after:
        raise RuntimeError('The client changed while its files were being checked. '
                           'Keep Battle.net open, let its check/update finish, close WoW, '
                           'and reinstall the matching diagnostic client before clicking Play.')
    if not diagnostic:
        raise RuntimeError('Battle.net restored the original executable. '
                           'Keep Battle.net open, let its check/update finish, and close WoW. '
                           'Run Install.command again, then click Play and run Start.command.')
    return after


def diagnostic_client_guard(app):
    fingerprint = require_diagnostic_client(app)

    def check():
        nonlocal fingerprint
        try:
            changed = client_fingerprint(app) != fingerprint
        except OSError as error:
            raise RuntimeError('Client files became unavailable while waiting. '
                               'Keep Battle.net open, let its check/update finish, close WoW, '
                               'and reinstall the diagnostic client before clicking Play.') from error
        if changed:
            try:
                fingerprint = require_diagnostic_client(app)
            except (OSError, RuntimeError) as error:
                raise RuntimeError(f'The client changed while waiting. {error}') from error

    return check


def show_status(endpoints):
    for endpoint in endpoints:
        state = endpoint.status
        readiness = 'ready' if state['ready'] else 'initializing'
        recording = 'recording' if state['recording'] else 'idle'
        print(f"PID {endpoint.pid}  build {BUILD}  {readiness}  {recording}  packets {state['packets']}")
        if state.get('error'):
            print(f"  {state['error']}")


def stop_recording(endpoint):
    reply = request(endpoint.path, endpoint.pid, 'STOP\n')
    if reply['recording']:
        raise RuntimeError('The diagnostic client still reports active recording after STOP.')
    return reply


def summarize(path):
    if not path.is_file():
        raise RuntimeError(f'The diagnostic client did not create the capture file: {path}')
    from inspect_pkt import inspect_capture
    summary = inspect_capture(path, 0)
    if not summary['build_matches']:
        raise RuntimeError('The recorded file has a different client build.')
    directions = ', '.join(f'{name}={count}' for name, count in summary['directions'].items())
    print(f"Saved {summary['packets']} packets, {summary['payload_bytes']} payload bytes" +
          (f', {directions}' if directions else ''), flush=True)
    print(f'Capture file  {path}', flush=True)
    return summary


def process_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def record(endpoint, locale, output_directory):
    if endpoint.status['recording']:
        raise RuntimeError(f'PID {endpoint.pid} is already recording. Use --stop to finish that capture.')
    output_directory = output_directory.expanduser().resolve()
    if '\n' in str(output_directory) or '\r' in str(output_directory):
        raise ValueError('The capture directory cannot contain line breaks.')
    output_directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    stamp = datetime.now().strftime('%Y%m%d-%H%M%S')
    capture = output_directory / f'{stamp}-{endpoint.pid}-{uuid.uuid4().hex[:8]}.pkt'
    try:
        state = request(endpoint.path, endpoint.pid, f'START\n{locale}\n{capture}\n')
    except CommandRejected:
        raise
    except (OSError, RuntimeError, KeyboardInterrupt):
        # START can reach the game even when its reply is interrupted or lost.
        try:
            recovered = request(endpoint.path, endpoint.pid, 'STATUS\n', require_ok=False)
            if recovered['recording'] and capture.is_file():
                stop_recording(endpoint)
        except (OSError, RuntimeError) as error:
            if process_alive(endpoint.pid):
                print(f'Could not confirm STOP after interrupted START  {error}', file=sys.stderr)
                print(f'Run Start.command --stop --pid {endpoint.pid} to stop recording.', file=sys.stderr)
        if capture.is_file():
            summarize(capture)
        raise
    if not state['recording']:
        raise RuntimeError('The diagnostic client did not enter recording mode.')
    print(f'Recording PID {endpoint.pid}, build {BUILD}, locale {locale}', flush=True)
    print(f'Capture file  {capture}', flush=True)
    print('Press Ctrl+C to stop recording. The game can continue running.', flush=True)
    shown_count = None
    stopped = True
    failed = False
    try:
        while state['recording']:
            if state['packets'] != shown_count:
                print(f"Packets  {state['packets']}", flush=True)
                shown_count = state['packets']
            time.sleep(1)
            state = request(endpoint.path, endpoint.pid, 'STATUS\n')
    except KeyboardInterrupt:
        print('\nStopping recording.', flush=True)
    except (OSError, RuntimeError) as error:
        failed = process_alive(endpoint.pid) or isinstance(error, CommandRejected)
        print(f'Control connection ended  {error}', flush=True)
    finally:
        if state['recording']:
            try:
                state = stop_recording(endpoint)
                print(f"Recording stopped after {state['packets']} packets.", flush=True)
            except (OSError, RuntimeError) as error:
                if process_alive(endpoint.pid):
                    print(f'Could not confirm STOP  {error}', file=sys.stderr)
                    print(f'Run Start.command --stop --pid {endpoint.pid} to stop recording.', file=sys.stderr)
                    stopped = False
    if state.get('error'):
        print(f"Capture error  {state['error']}", file=sys.stderr)
        failed = True
    summarize(capture)
    return 0 if stopped and not failed else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--status', action='store_true', help='Show diagnostic clients and exit')
    action.add_argument('--stop', action='store_true', help='Stop recording in the selected client')
    action.add_argument('--build', action='store_true', help='Recompile the capture library and exit')
    action.add_argument('--check', action='store_true', help='Verify the installed client and exit')
    parser.add_argument('--pid', type=int, help='Select a diagnostic game process')
    parser.add_argument('--locale', help='PKT locale, inferred from Config.wtf when omitted')
    parser.add_argument('--output-dir', type=Path, default=PACKAGE / 'captures')
    parser.add_argument('--client-app', type=Path, default=DEFAULT_APP,
                        help='Client used for locale detection and --check')
    args = parser.parse_args(argv)
    if sys.platform != 'darwin' or platform.machine() != 'arm64':
        parser.error('Use native ARM64 Python on an Apple Silicon Mac.')
    if args.pid is not None and not 1 <= args.pid <= 0x7FFFFFFF:
        parser.error('--pid must be a positive process ID.')
    app = args.client_app.expanduser().resolve()
    if args.build:
        build()
        return 0
    if args.check:
        diagnostic = validate_client(app)
        kind = 'diagnostic' if diagnostic else 'original on disk (diagnostic executable is not installed)'
        print(f'Verified {kind} client 12.1.7.{BUILD}, executable SHA256 matched.')
        return 0
    if args.status:
        endpoints = discover(args.pid, deadline=time.monotonic() + SOCKET_TIMEOUT)
        if not endpoints:
            print(f'No running diagnostic WoW Retail {BUILD} clients found.')
            return 1
        show_status(endpoints)
        return 0
    if args.stop:
        endpoint = choose_endpoint(args.pid, wait_seconds=SOCKET_TIMEOUT)
        state = stop_recording(endpoint)
        print(f"Recording stopped in PID {endpoint.pid}, packets {state['packets']}.")
        return 0
    check_client = diagnostic_client_guard(app)
    locale = validate_locale(args.locale or infer_locale(app))
    print(f'Waiting up to {int(WAIT_SECONDS)} seconds for diagnostic WoW Retail {BUILD}.', flush=True)
    endpoint = choose_endpoint(args.pid, check_client=check_client)
    return record(endpoint, locale, args.output_dir)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print('\nStopped waiting.', file=sys.stderr)
        raise SystemExit(130)
    except (OSError, RuntimeError, ValueError) as error:
        print(f'Error  {error}', file=sys.stderr)
        raise SystemExit(1)
