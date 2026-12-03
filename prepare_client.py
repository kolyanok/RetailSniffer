#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Publication adaptation 2026-12-03: use a repository-local staging directory.
"""Prepare, install and restore the exact macOS Retail 71263 capture client.

Preparation only writes to this package and its workspace staging directory.
Installation replaces Contents inside the selected application after a verified
full backup. No launch arguments, account data, game cache or system settings
are read or changed.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import plistlib
import shutil
import struct
import subprocess
import sys
import uuid


PACKAGE = Path(__file__).resolve().parent
DEFAULT_APP = Path('/Applications/World of Warcraft/_retail_/World of Warcraft.app')
DEFAULT_STAGING = PACKAGE / 'prepared-client'
EXPECTED_VERSION = '12.1.7.71263'
EXPECTED_ORIGINAL_SHA256 = 'f59cf28a34cfb764f744b11b951f6232f3f61446ae0bf6dad67fe4570ad33a0a'
LIBRARY_NAME = 'RetailSniffer.dylib'
LOAD_PATH = '@executable_path/../Frameworks/' + LIBRARY_NAME
EXECUTABLE = Path('Contents/MacOS/World of Warcraft')
LIBRARY = Path('Contents/Frameworks') / LIBRARY_NAME
PREPARED_MANIFEST = 'prepared-client.json'
INSTALL_STATE = PACKAGE / 'installation.json'


def now():
    return datetime.now(timezone.utc).isoformat()


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def tree_sha256(app):
    """Include names, symlink targets and every file, without following links."""
    digest = hashlib.sha256()
    for path in sorted(app.rglob('*'), key=lambda item: item.relative_to(app).as_posix()):
        relative = path.relative_to(app).as_posix().encode('utf-8')
        if path.is_symlink():
            kind, value = b'L', path.readlink().as_posix().encode('utf-8')
        elif path.is_file():
            kind, value = b'F', bytes.fromhex(sha256(path))
        elif path.is_dir():
            kind, value = b'D', b''
        else:
            raise RuntimeError(f'Unexpected application entry: {path}')
        digest.update(kind + struct.pack('<I', len(relative)) + relative)
        digest.update(struct.pack('<I', len(value)) + value)
    return digest.hexdigest()


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8'))


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.new-' + uuid.uuid4().hex)
    try:
        temporary.write_text(json.dumps(value, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
        temporary.chmod(0o600)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def run(command):
    result = subprocess.run(list(map(str, command)), text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip() or f'{command[0]} failed')
    return result.stdout


def clone(source, target):
    if target.exists() or target.is_symlink():
        raise RuntimeError(f'Refusing to overwrite a copy destination: {target}')
    target.parent.mkdir(parents=True, exist_ok=True)
    # APFS copy-on-write avoids duplicating the application's unchanged assets.
    run(['/bin/cp', '-cRp', source, target])


def version(app):
    with (app / 'Contents/Info.plist').open('rb') as stream:
        info = plistlib.load(stream)
    return info.get('CFBundleVersion')


def validate_original(app):
    if app.is_symlink() or not app.is_dir():
        raise RuntimeError(f'Expected a regular application directory: {app}')
    if version(app) != EXPECTED_VERSION:
        raise RuntimeError(f'Expected client {EXPECTED_VERSION}; found {version(app)}')
    actual = sha256(app / EXECUTABLE)
    if actual != EXPECTED_ORIGINAL_SHA256:
        raise RuntimeError('The executable is not the researched original Retail 71263. No files changed.')
    if {entry.name for entry in app.iterdir()} != {'Contents'}:
        raise RuntimeError('Unexpected files outside the application Contents directory. No files changed.')


def insert_load_command(executable):
    """Insert one dylib command into existing ARM64 Mach-O header padding."""
    data = bytearray(executable.read_bytes())
    header = struct.unpack_from('<IiiIIIII', data)
    magic, cpu, subtype, filetype, count, command_bytes, flags, reserved = header
    if magic != 0xFEEDFACF or cpu != 0x0100000C or filetype != 2:
        raise RuntimeError('Expected a thin ARM64 MH_EXECUTE image')
    position = 32
    first_section = len(data)
    for _ in range(count):
        command, size = struct.unpack_from('<II', data, position)
        if size < 8 or position + size > 32 + command_bytes:
            raise RuntimeError('Invalid Mach-O load command bounds')
        if command == 0x19:  # LC_SEGMENT_64
            section_count = struct.unpack_from('<I', data, position + 64)[0]
            if size < 72 + 80 * section_count:
                raise RuntimeError('Invalid Mach-O section table bounds')
            for index in range(section_count):
                section = position + 72 + index * 80
                offset = struct.unpack_from('<I', data, section + 48)[0]
                if offset:
                    first_section = min(first_section, offset)
        if command in (0xC, 0x80000018, 0x8000001F):
            name_offset = struct.unpack_from('<I', data, position + 8)[0]
            name = bytes(data[position + name_offset:position + size]).split(b'\0', 1)[0]
            if name == LOAD_PATH.encode():
                raise RuntimeError('The capture library is already in this executable')
        position += size
    if position != 32 + command_bytes:
        raise RuntimeError('Inconsistent Mach-O command table size')
    name = LOAD_PATH.encode('utf-8') + b'\0'
    command_size = (24 + len(name) + 7) & ~7
    if position + command_size > first_section or any(data[position:position + command_size]):
        raise RuntimeError('Insufficient empty Mach-O header padding; executable left unchanged')
    command = struct.pack('<IIIIII', 0xC, command_size, 24, 0, 0, 0) + name
    command += b'\0' * (command_size - len(command))
    data[position:position + command_size] = command
    struct.pack_into('<II', data, 16, count + 1, command_bytes + command_size)
    executable.write_bytes(data)


def prepare(source, staging):
    validate_original(source)
    library = PACKAGE / LIBRARY_NAME
    if not library.is_file():
        raise RuntimeError('Build RetailSniffer.dylib before preparing the application')
    run(['/usr/bin/codesign', '--verify', '--strict', library])
    original_tree = tree_sha256(source)
    staging.mkdir(parents=True, exist_ok=True)
    manifest_path = staging / PREPARED_MANIFEST
    target = staging / 'World of Warcraft.app'
    if target.exists():
        if not manifest_path.is_file() or read_json(manifest_path).get('stage_app') != str(target):
            raise RuntimeError(f'Unrecognized staging application exists: {target}')
        shutil.rmtree(target)
    clone(source, target)
    try:
        executable = target / EXECUTABLE
        thin = executable.with_name('World of Warcraft.arm64-new')
        run(['/usr/bin/lipo', executable, '-thin', 'arm64', '-output', thin])
        thin.chmod(executable.stat().st_mode & 0o777)
        thin.replace(executable)
        insert_load_command(executable)
        destination_library = target / LIBRARY
        if destination_library.is_symlink():
            raise RuntimeError('The original app contains an unexpected capture-library symlink')
        if destination_library.exists():
            # Battle.net repair can restore only the main executable while
            # leaving the previously installed, known capture library behind.
            # Reapply only our identical library in the staging copy.
            if not destination_library.is_file() or sha256(destination_library) not in {sha256(library), '4806265b7b837c7ca64ceafb7850deb83bf4b61d876e945a01b9a4dc4f5b0f6b'}:
                raise RuntimeError('The original app contains an unrecognized RetailSniffer.dylib')
            destination_library.unlink()
        destination_library.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(library, destination_library)
        # Apple treats MacOS entries as nested code. The shipped ICU data file
        # is data, so retain its lookup path through a relative resource link.
        # The original bundle and data remain untouched in the source/backup.
        icu_data = target / 'Contents/MacOS/icudt78l.dat'
        icu_resource = target / 'Contents/Resources/icudt78l.dat'
        if icu_data.is_file() and not icu_data.is_symlink():
            if icu_resource.exists():
                raise RuntimeError('Unexpected existing ICU resource destination')
            icu_data.rename(icu_resource)
            icu_data.symlink_to('../Resources/icudt78l.dat')
        entitlements = staging / 'capture-entitlements.plist'
        entitlements.write_bytes(plistlib.dumps({
            'com.apple.security.cs.allow-jit': True,
            'com.apple.security.cs.allow-unsigned-executable-memory': True,
            'com.apple.security.cs.disable-executable-page-protection': True,
            'com.apple.security.cs.disable-library-validation': True,
            'com.apple.security.device.audio-input': True,
        }))
        # Existing nested ARM64 signatures in this exact distribution do not
        # verify. Re-sign dependencies before the containing helper/main app.
        for nested_library in sorted(target.rglob('*.dylib')):
            if nested_library != destination_library:
                run(['/usr/bin/codesign', '--force', '--sign', '-', nested_library])
        for nested_app in sorted(target.rglob('*.app'), key=lambda item: len(item.parts), reverse=True):
            run(['/usr/bin/codesign', '--force', '--sign', '-', nested_app])
        run(['/usr/bin/codesign', '--force', '--sign', '-', '--entitlements', entitlements, target])
        run(['/usr/bin/codesign', '--verify', '--deep', '--strict', target])
        manifest = {
            'format': 1, 'client_version': EXPECTED_VERSION, 'prepared_utc': now(),
            'source_app': str(source), 'stage_app': str(target),
            'original_executable_sha256': EXPECTED_ORIGINAL_SHA256,
            'original_tree_sha256': original_tree,
            'diagnostic_executable_sha256': sha256(executable),
            'diagnostic_library_sha256': sha256(destination_library),
            'diagnostic_tree_sha256': tree_sha256(target),
            'bundle_adjustments': [
                'Thin main executable to arm64 and add capture library load command',
                'Move unchanged ICU data into Resources with original MacOS path symlink',
                'Ad-hoc sign nested libraries, voice helper and application',
            ],
        }
        write_json(manifest_path, manifest)
        profile_path = PACKAGE / 'profile.json'
        profile = read_json(profile_path)
        if profile.get('universal_sha256') != EXPECTED_ORIGINAL_SHA256:
            raise RuntimeError('Capture profile does not match the researched original executable')
        profile['diagnostic_executable_sha256'] = manifest['diagnostic_executable_sha256']
        profile['diagnostic_library_sha256'] = manifest['diagnostic_library_sha256']
        write_json(profile_path, profile)
        return manifest
    except BaseException:
        shutil.rmtree(target)
        raise


def prepared(staging):
    manifest = read_json(staging / PREPARED_MANIFEST)
    app = Path(manifest['stage_app'])
    if app != staging / 'World of Warcraft.app' or manifest.get('client_version') != EXPECTED_VERSION:
        raise RuntimeError('Unrecognized staging manifest')
    if version(app) != EXPECTED_VERSION or sha256(app / EXECUTABLE) != manifest['diagnostic_executable_sha256']:
        raise RuntimeError('The prepared executable changed. Run --prepare again.')
    if (sha256(PACKAGE / LIBRARY_NAME) != manifest['diagnostic_library_sha256']
            or sha256(app / LIBRARY) != manifest['diagnostic_library_sha256']
            or tree_sha256(app) != manifest['diagnostic_tree_sha256']):
        raise RuntimeError('The capture library or prepared application changed. Run --prepare again.')
    run(['/usr/bin/codesign', '--verify', '--deep', '--strict', app])
    return manifest, app


def replace_contents(target_app, replacement_app, expected_before, expected_after):
    """Prepare locally, rename on the same filesystem, and roll back failures."""
    suffix = uuid.uuid4().hex
    incoming = target_app / ('.RetailSniffer-incoming-' + suffix)
    previous = target_app / ('.RetailSniffer-previous-' + suffix)
    contents = target_app / 'Contents'
    swapped = False
    moved_old = False
    clone(replacement_app / 'Contents', incoming)
    try:
        # Compare Contents alone: the candidate is now another child of app.
        if tree_sha256(contents) != expected_before:
            raise RuntimeError('The installed app changed while preparing replacement. No replacement made.')
        contents.rename(previous)
        moved_old = True
        incoming.rename(contents)
        swapped = True
        if tree_sha256(contents) != expected_after:
            raise RuntimeError('Installed application verification failed; restoring the previous Contents')
    except BaseException:
        if swapped:
            contents.rename(incoming)
        if moved_old:
            previous.rename(contents)
        raise
    finally:
        if incoming.exists():
            shutil.rmtree(incoming)
    shutil.rmtree(previous)


def install(source, staging, confirmed_closed):
    if not confirmed_closed:
        raise RuntimeError('Close WoW and verify that it is closed, then pass --confirmed-closed')
    manifest, stage_app = prepared(staging)
    validate_original(source)
    if tree_sha256(source) != manifest['original_tree_sha256']:
        raise RuntimeError('The original application changed since preparation. Run --prepare again.')
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8]
    backup = PACKAGE / 'backups' / stamp / 'World of Warcraft.app'
    clone(source, backup)
    if tree_sha256(backup) != manifest['original_tree_sha256']:
        raise RuntimeError('Backup verification failed. Installed application was not changed.')
    state = dict(manifest, installed_app=str(source), backup_app=str(backup),
                 backup_created_utc=now(), installed=False)
    write_json(backup.parent / 'backup.json', state)
    write_json(INSTALL_STATE, state)
    replace_contents(source, stage_app, tree_sha256(backup / 'Contents'), tree_sha256(stage_app / 'Contents'))
    if tree_sha256(source) != manifest['diagnostic_tree_sha256']:
        raise RuntimeError('Unexpected installed app digest. Keep backup and inspect installation.json.')
    run(['/usr/bin/codesign', '--verify', '--deep', '--strict', source])
    state.update(installed=True, installed_utc=now())
    write_json(INSTALL_STATE, state)
    return state


def restore(source, confirmed_closed):
    if not confirmed_closed:
        raise RuntimeError('Close WoW and verify that it is closed, then pass --confirmed-closed')
    state = read_json(INSTALL_STATE)
    if str(source) != state.get('installed_app'):
        raise RuntimeError('Selected app differs from the installation record')
    if sha256(source / EXECUTABLE) == EXPECTED_ORIGINAL_SHA256:
        return {'restored': False, 'reason': 'Original executable is already installed; no files changed'}
    if (sha256(source / EXECUTABLE) != state['diagnostic_executable_sha256']
            or tree_sha256(source) != state['diagnostic_tree_sha256']):
        raise RuntimeError('The installed app has changed, possibly from a Battle.net update. Restore refused to avoid overwriting it.')
    backup = Path(state['backup_app'])
    validate_original(backup)
    if tree_sha256(backup) != state['original_tree_sha256']:
        raise RuntimeError('Backup contents changed. Restore refused.')
    replace_contents(source, backup, tree_sha256(source / 'Contents'), tree_sha256(backup / 'Contents'))
    validate_original(source)
    if tree_sha256(source) != state['original_tree_sha256']:
        raise RuntimeError('Restored app differs from the original backup')
    state.update(installed=False, restored_utc=now())
    write_json(INSTALL_STATE, state)
    return {'restored': True, 'app': str(source), 'backup_app': str(backup)}


def check(source, staging):
    actual_version = version(source)
    actual_hash = sha256(source / EXECUTABLE)
    if actual_version != EXPECTED_VERSION:
        raise RuntimeError(f'Expected {EXPECTED_VERSION}; found {actual_version}')
    if actual_hash == EXPECTED_ORIGINAL_SHA256:
        return {'client_version': actual_version, 'state': 'original', 'app': str(source)}
    if INSTALL_STATE.is_file():
        state = read_json(INSTALL_STATE)
        if (state.get('installed_app') == str(source)
                and actual_hash == state.get('diagnostic_executable_sha256')
                and tree_sha256(source) == state.get('diagnostic_tree_sha256')):
            run(['/usr/bin/codesign', '--verify', '--deep', '--strict', source])
            return {'client_version': actual_version, 'state': 'capture-installed', 'app': str(source),
                    'backup_app': state['backup_app']}
    if (staging / PREPARED_MANIFEST).is_file():
        manifest, app = prepared(staging)
        if app == source:
            return {'client_version': actual_version, 'state': 'prepared', 'app': str(source)}
    raise RuntimeError('Unrecognized executable or modified capture application')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    for name in ('prepare', 'install', 'restore', 'check'):
        action.add_argument('--' + name, action='store_true')
    parser.add_argument('--source-app', type=Path, default=DEFAULT_APP)
    parser.add_argument('--staging', type=Path, default=DEFAULT_STAGING)
    parser.add_argument('--confirmed-closed', action='store_true',
                        help='Caller has verified WoW is closed before installing/restoring')
    arguments = parser.parse_args()
    if sys.platform != 'darwin':
        parser.error('This installer requires macOS')
    source = arguments.source_app.expanduser().absolute()
    staging = arguments.staging.expanduser().absolute()
    if arguments.prepare:
        result = prepare(source, staging)
    elif arguments.install:
        result = install(source, staging, arguments.confirmed_closed)
    elif arguments.restore:
        result = restore(source, arguments.confirmed_closed)
    else:
        result = check(source, staging)
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, ValueError, KeyError, struct.error) as error:
        print(f'Error: {error}', file=sys.stderr)
        raise SystemExit(1)
