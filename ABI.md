# ARM64 Retail 12.1.7.71240 capture profile

Preferred image base: `0x100000000`. This profile documents the exact macOS
ARM64 Retail 12.1.7.71240 executable identified in `profile.json`. Addresses and
names below were checked against the unpacked runtime code; function names are
inferred. Proprietary executable bytes, plaintext dumps and disassemblies are
not distributed in this repository.

On-disk `__text` is packed. The audited runtime text spans preferred VA
`0x100004c00`, size `0x2ee73a0`. The hashes in `profile.json` identify the original
universal executable, its ARM64 slice and that audited runtime text.

## Send

Entry VA `0x1010b94c8`, RVA `0x10b94c8`; first 16 bytes:
`ff4302d1fc6f03a9fa6704a9f85f05a9`. These are PC-independent stack operations.
Registers: x0 NetClient, x1 CDataStore, x2 requested connection index.

The audited send entry shows x0/x1/x2 saved to x20/x22/x21 at `0x1010b94e8..f0`.
It acquires the NetClient lock and requires uint32 `[NetClient+0xb0] == 5`
at `0x1010b9500..08`. At `0x1010b950c..14` it computes
`size - readPosition` from CDataStore offsets 0x14 and 0x18 and rejects zero.

The datastore helper independently verifies the serialized buffer layout in helper
`0x100039030`: data pointer at 0x8, capacity at 0x10, size at 0x14, read cursor
at 0x18. At `0x100039090..9c` it returns data+cursor and advances cursor by the
requested byte count. The first unread uint32 is the opcode; payload follows.
Capture must validate cursor <= size <= capacity and byteCount >= 4.

The route helper at `0x1000cd1bc` is exactly unsigned(w0) < 2. Valid requested
routes 0 and 1 are copied into x26. Otherwise routing is selected by opcode.
Therefore the entry hook records the requested route; an automatic selector
must remain UINT32_MAX rather than claim a known selected connection.

The entry records send attempts before later rejection or transport failure.

## Receive

Entry VA `0x1010b9c5c`, RVA `0x10b9c5c`; first 16 bytes:
`ff4306d1fc6f14a9f85f15a9f65716a9`. These are PC-independent stack operations.
Registers: x0 NetClient, x1 connection object, x2 opaque context, x3 packet bytes,
w4 byte count including the four-byte opcode.

The audited receive entry rejects null x3 and counts <=3 at `0x1010b9c90..9c`.
It compares the connection pointer against slots NetClient+0x1b8, +0x1c0,
+0x1c8, +0x1d0. The original additionally calls connection vtable+0x108 and
expects state 6 before processing. At `0x1010b9d88..94` the flags address is
NetClient+0x248+connectionIndex*0x148, and bit0 gates the server greeting.
The greeting is 52 bytes with the same SERVER TO CLIENT V2 text as Forever.
The opcode is loaded from `[x3]` at `0x1010b9d98`.

Wrappers remain `0x4e000d` (multiple) and `0x4e000e` (compressed).
The multiple wrapper loops over inner packets and recursively calls the same
receive entry at `0x1010b9e00`, with x3 set to the inner opcode and w4 its size.
The compressed wrapper dispatches to `0x1010ba278`. The decompression helper verifies
length/checksum/decompression checks and the recursive receive call at
`0x1010ba404`, with decoded x3 buffer and w4 length. Skipping only the two outer
wrapper opcodes captures recursive leaves once. Do not suppress nested receive
callbacks solely because the original receive function is already executing.

## Compatibility limits

All fields consumed by the Forever 71139 packet callbacks are unchanged.
Both entry signatures are identical to that build, although each signature is
not globally unique: exact executable hash, RVA, and readiness checks remain
necessary. The existing gateway must preserve GPRs, Q0..Q31, NZCV, FPCR and FPSR,
and tailcall the displaced original because its return type was not established.

The CVar/bot bridge was deliberately excluded. No server, certificate,
gameplay, or anti-cheat change was made. Live packet capture and WowPacketParser
coverage for build 71240 have not been validated by this profile audit.

## Porting to another build

Do not reuse these addresses for another executable. Re-audit its original
hashes, entry instructions, argument registers, CDataStore layout, container
recursion and readiness checks before enabling hooks. The repository does not
include the proprietary client or the private analysis artifacts used for this
profile.
