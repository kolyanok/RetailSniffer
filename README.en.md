# RetailSniffer — macOS ARM64, build 71263

English | [Русский](README.md)

A WoW Retail **12.1.7.71263** game packet sniffer for Apple Silicon. It records decrypted messages in **PKT 3.1**, a file format compatible with TrinityCore/WowPacketParser tools. Recording is controlled through a local Unix socket.

This is an experimental profile for one exact client build. Windows, Intel Macs, Rosetta, and other builds are unsupported. This repository contains the sniffer source code and installer; it does not include the WoW client, game data, user captures, or backups.

## Requirements

- An Apple Silicon Mac running macOS 14 or later.
- Native ARM64 Python 3 and Apple Command Line Tools (`clang`, `codesign`, `lipo`).
- Your own installed copy of Retail **12.1.7.71263**. The installer verifies the version and SHA256 hash of the original executable.

The default application path is `/Applications/World of Warcraft/_retail_/World of Warcraft.app`. For a different location, pass `--source-app` to the installer and `--client-app` to the recording controller.

## Build and install

From the repository directory, run:

```sh
python3 sniffer.py --build
```

First open Battle.net and wait for its file checks and updates to finish. **Keep Battle.net open for login, and quit WoW completely.** Then open `Install.command`. It prepares a diagnostic copy in `prepared-client/`, saves a verified application backup in `backups/`, and replaces the installed application's `Contents` directory. Installation does not launch the game. Installation metadata is saved in `installation.json`.

After installation, click **Play** in the already open Battle.net launcher. Launch WoW through Battle.net; do not launch the application or executable directly.

For command-line installation at a custom path:

```sh
# Battle.net is open and has finished its file checks and updates.
python3 prepare_client.py --prepare --source-app '/path/to/World of Warcraft.app'
# Only after the game has fully exited; keep Battle.net open:
python3 prepare_client.py --install --confirmed-closed --source-app '/path/to/World of Warcraft.app'
python3 prepare_client.py --check --source-app '/path/to/World of Warcraft.app'
# Then click Play in the already open Battle.net launcher.
```

Do not use `--confirmed-closed` while the game is running. Do not run the installer with `sudo`.

Installation adds a load command for `RetailSniffer.dylib`, keeps the ARM64 slice of the executable, and applies an ad-hoc signature to the diagnostic application with the required entitlements. This replaces Blizzard's original signature in the diagnostic copy; a complete copy of the original application is kept for restoration. The installer refuses to proceed if the version is unknown or files have been modified.

## Record packets

1. With Battle.net still open after installation, click **Play** to launch the installed Retail client. Restarting Battle.net can restore the original executable. If that happens, quit WoW, wait for the launcher's file checks and updates to finish, keep Battle.net open, and run `Install.command` again before clicking **Play**.
2. Before performing the actions you want to capture, open `Start.command`. You should see `Recording`, a `.pkt` file path, and an increasing `Packets` counter.
3. Open quest and NPC dialogs, perform the relevant actions, and open the quest turn-in window.
4. Press **Ctrl+C** in the sniffer window. Recording stops while the game keeps running. Exiting the game also ends the session.

Captures are saved in `captures/` with access restricted to the current user. The sniffer itself does not send anything over the network. Packets may contain private in-game messages; review captures before sharing them. `.gitignore` excludes captures, backups, and local installation state.

```sh
./Start.command --status
./Start.command --stop
./Start.command --check
./Start.command --locale ruRU
python3 inspect_pkt.py captures/example.pkt
```

If several diagnostic clients are running, add `--pid PID`. For a different application path, for example:

```sh
python3 sniffer.py --client-app '/path/to/World of Warcraft.app' --locale ruRU
```

`--locale` sets the locale label in the PKT file; it does not change the game's language. To capture Russian text, the game itself must display Russian text. If a dialog is already in the client cache, the server may not send it again. Handle cache clearing separately, with the game closed and a backup saved first.

## Restore and reinstall

To restore the saved original application, quit WoW completely and open `Restore.command`. The script refuses to overwrite an application that Battle.net has already changed since installation.

Battle.net can restore the original executable when Battle.net itself starts. If the build is still **71263**, wait for the launcher's file checks and updates to finish, keep Battle.net open, quit WoW, and run `Install.command`. Then click **Play** in the open launcher. The recording controller checks the installed client before recording and while waiting for it to become ready, and reports if the executable has been replaced. A different client build requires a newly researched profile and a new library build; do not reuse addresses from another client.

## Validation and limitations

For build **71263**, the library build and synthetic writer tests passed. The hooks reached their ready state in the client, and a START/STOP smoke test passed. The installer checks the full application and backup hashes, as well as the integrity of the ad-hoc signature. A read-only snapshot of the complete-record prefix of a live gameplay capture validated as PKT 3.1 build 71263: **20,558 packets**, including 20,078 SMSG and 480 CMSG. The ongoing recording was left untouched, and the raw capture is not distributed.

```sh
sh tests/run.sh
```

The test writes 400 synthetic packets from four threads and verifies that they can be read back. It also checks the PKT format, concurrent recording, buffer bounds, and prevention of file overwrites. Seven controller regression tests cover client replacement while waiting and stopping a recording after an on-disk executable replacement. These tests do not launch WoW. Hook readiness and START/STOP were checked separately in the client. Address and structure details are documented in [ABI.md](ABI.md) and [profile.json](profile.json).

WowPacketParser's decoding coverage for build **71263** depends on its version and opcode handlers. Successfully recording a PKT file does not guarantee complete SQL or text output. For each new scenario, verify an actual capture and an increasing packet counter. Compatibility with the official service's rules and protection mechanisms is not guaranteed.

## Licensing and credits

This port is based on ForeverSniffer for macOS ARM64. The main code is licensed under **GPL-2.0-or-later** ([LICENSE](LICENSE)); the ARM64 hook and gateway include **MIT** notices ([MIT-LICENSE](MIT-LICENSE)). Notices in the source files have been preserved.

The packet format was cross-checked against [TrinityCore PacketLog](https://github.com/TrinityCore/TrinityCore/blob/master/src/server/game/Server/Protocol/PacketLog.cpp) and [WowPacketParser](https://github.com/TrinityCore/WowPacketParser). Related projects include [Whiff](https://github.com/Zedron/Whiff) and [Katy](https://github.com/Konctantin/Katy).
