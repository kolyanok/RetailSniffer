# Retail 12.1.7.71263 ARM64 capture ABI

This profile is pinned to the original universal and ARM64 hashes in profile.json. It was checked against a runtime plaintext code image from an isolated copy of that exact client.

Send entry: VA `0x1010b67b8`, RVA `0x10b67b8`, function size 908 bytes. Entry bytes: `ff4302d1fc6f03a9fa6704a9f85f05a9`.

Send arguments are x0 NetClient, x1 CDataStore, x2 connection selector. NetClient state at +0xb0 must equal 5. CDataStore has buffer +8, capacity +0x10, size +0x14, cursor +0x18. The selector helper at `0x1000ca414` checks unsigned selector <2; it is confirmed by the actual BL at `0x1010b680c`. The adjacent helper at ca408 checks <8 and is not the selected helper.

Receive entry: VA `0x1010b6f4c`, RVA `0x10b6f4c`, function size 1396 bytes. Entry bytes: `ff4306d1fc6f14a9f85f15a9f65716a9`.

Receive arguments are x0 NetClient, x1 connection, x2 context, x3 packet buffer, w4 length including 4-byte opcode. Connection slots are at +0x1b8, count4; per-connection flags at +0x248 + index*0x148, bit0 indicates completed greeting. Multiple/compressed wrapper opcodes remain 0x4e000d/0x4e000e, so outer containers are excluded while recursive decoded packets are recorded. Recursive calls at 0x1010b70f0 and0x1010b76f4 target the receive entry; decompressor is0x1010b7568.

Both entry prologues are within LC_FUNCTION_STARTS boundaries. Two independent full-function audits found no changed capture ABI/layout instructions; changed references were branch/global relocations. Hook installation still requires matching exact prologue bytes and exact bundle build. The gateway preserves the existing ARM64 register snapshot ABI.

Validation: library compiled with warnings as errors; writer concurrency/bounds/exclusive-file tests passed, producing400 synthetic packets in both directions with build71263. An isolated runtime client reached READY; STATUS, START and STOP succeeded, with a valid empty PKT3.1 header. A separate read-only complete-record prefix of an ongoing gameplay capture validated as PKT 3.1 build 71263, with 20,558 packets (20,078 SMSG and 480 CMSG). The recording was not stopped or modified; raw captures and client code are not distributed. This does not establish WowPacketParser opcode coverage or support for any other client build.
