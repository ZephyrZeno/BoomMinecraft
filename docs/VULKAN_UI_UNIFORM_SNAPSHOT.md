# Seven-program ASM uniform snapshots, ABI1

This is a standalone AMD64 CPU component for the seven original1.21.1 UI shader
uniform layouts closed by664. All delivered writer, query and acquire code is
MASM. Python files are Source/build/reference/test tools. Java gfn/faz execution,
texture issuers, pipeline state, projection/viewport/clip depth, Vulkan submission
and automatic launcher integration remain separate work.

`vulkan-ui-uniform-source.py` replays the existing formal shader Source proof from
the locked client archive using `vulkan-ui-shader-build.source_inputs`. The
contract binds the complete actual program layouts, Class/Code digests, gfn
field-read/getter/setter PCs and faz Matrix4f.get(FloatBuffer)/upload provenance.
The contract/tag changes when this Source identity or layout policy changes.
The formal664 `pack_uniforms(layout, explicit_values)` remains the independent
CPU reference. No runtime operation reads JSON defaults.

## Input and program identity

Win64 entry:

```c
uint32_t boom_ui_uniform_input_size_v1(uint32_t program);
uint32_t boom_ui_uniform_snapshot_size_v1(uint32_t program);
uint32_t boom_ui_uniform_snapshot_write_v1(
    const void *input, uint64_t input_bytes,
    void *snapshot, uint64_t snapshot_bytes);
const void *boom_ui_uniform_snapshot_acquire_v1(
    const void *snapshot, uint64_t snapshot_bytes, uint32_t expected_program);
```

The query functions return0 for unknown IDs. Program IDs are a new local ABI;
they are not Java runtime class or method IDs.

| ID | Original program | Input bytes | std140 bytes | Snapshot bytes | Required mask |
| --- | --- | --- | --- | --- | --- |
| 1 | rendertype_gui | 160 | 144 | 176 | 7 |
| 2 | rendertype_gui_overlay | 160 | 144 | 176 | 7 |
| 3 | position | 188 | 192 | 224 | 127 |
| 4 | position_color | 160 | 144 | 176 | 7 |
| 5 | position_tex | 160 | 144 | 176 | 7 |
| 6 | position_tex_color | 160 | 144 | 176 | 7 |
| 7 | rendertype_text | 188 | 192 | 224 | 127 |

Input is4-byte aligned, little-endian and has exactly the selected size. Its
first16 bytes are four DWORDs: magic `0x31554942` (`BIU1`), ABI1, program ID and
the exact member-presence mask. Bits0..6 correspond in order to the following
members. Fog values are required only for position/text; extra fields/mask bits
are rejected for the five basic profiles.

| Member | Input offset | Components | std140 output offset |
| --- | --- | --- | --- |
| ModelViewMat | 16 | 16 float32 | 0 |
| ProjMat | 80 | 16 float32 | 64 |
| ColorModulator | 144 | 4 float32 | 128 |
| FogStart | 160 | 1 float32 | 144 |
| FogEnd | 164 | 1 float32 | 148 |
| FogColor | 168 | 4 float32 | 160 |
| FogShape | 184 | 1 signed int32 | 176 |

All floats must be finite binary32. Classification uses integer exponent bits;
it does not change MXCSR or perform floating arithmetic. Signed zero and
subnormal bits survive. FogShape is a signed32 bit pattern, not a float lane.
The writer imposes no new color clamp, fog ordering, FogShape enum restriction,
matrix transpose or coordinate adjustment.

ModelViewMat and ProjMat preserve the exact scalar order produced by the future
ASM implementation of the original per-draw Matrix4f.get path. In original
gfn slot18 they come from parameters/local2 and local3. ColorModulator comes
from getShaderColor; fog values come from the original fog getters and integer
FogShape method. Supplying these values from those Java paths is not yet wired.

## Independent immutable output

Snapshot memory is16-byte aligned, has exactly the queried extent and is backed
by ordinary cached RAM. Its32-byte envelope is followed by the complete std140
payload at offset32:

| Offset | Field |
| --- | --- |
| 0 | atomic DWORD state:0 empty,1 writing,2 ready |
| 4 | DWORD ABI1 |
| 8 | DWORD original program ID |
| 12 | DWORD std140 payload length |
| 16 | QWORD layout tag from the Source contract |
| 24 | QWORD reserved zero |
| 32 | independent144B or192B std140 payload |

The caller initializes only state0 before first use and owns an exclusive output
RAM lease. All input bytes are captured into a private stack buffer. The writer
checks the complete captured input, typed sizes, masks, program, float lanes,
pointer arithmetic, alignment and disjoint spans before touching the output.
Only then does LOCK CMPXCHG claim state0→1. A successful claimant fills the
entire envelope and payload, then publishes state2. No error branch exists
after claiming. x86-64 ordering of ordinary cached stores provides release
publication; the reader's aligned state load provides acquire ordering.

Two producers racing for one destination yield one successful claimant. Ready
and Writing records both reject subsequent writes. The reader returns a payload
pointer only for a matching Ready envelope, length, program and layout tag.
It does not authenticate a caller-forged Ready record or reclassify its payload.

Every draw uses a distinct empty snapshot object. The owner retains its read
lease until all consumers finish and does not mutate Ready memory. This module
offers no reset/recycle entry point. A later arena owner may reclaim memory only
after every consumer retires. Vulkan device-specific buffer alignment, upload
ownership, flushes, descriptor generation and GPU lifetime are not implemented
by this CPU object; the renderer consumes the contiguous payload when ready.

Padding is fully initialized: fog bytes152..159 and180..191 are zero. Basic
snapshots contain exactly144 payload bytes. Later input changes and later draws
cannot affect an existing snapshot.

Pointer validation is numerical, not an OS memory probe. The caller must supply
live readable input and writable destination RAM leases for the entire declared
spans, keep input immutable during capture, and retain output ownership during
the call. NULL, misalignment, invalid exact extents, overflow/non-user canonical
ranges and full/partial overlap are rejected. Arbitrary unmapped pointers cannot
be made readable by a span argument. End-exclusive addresses above
`0x00007fffffffffff` are rejected. Adjacent disjoint spans are allowed.

## Status and Win64 ABI

| Value | Meaning |
| --- | --- |
| 0 | complete Ready snapshot committed |
| 1 | invalid input pointer/alignment/extent/range |
| 2 | invalid output pointer/alignment/extent/range |
| 3 | input/output spans overlap |
| 4 | input magic/ABI differs |
| 5 | unknown original program ID |
| 6 | incomplete or extra field mask |
| 7 | nonfinite binary32 component |
| 8 | destination already Writing/Ready/otherwise nonempty |

Validation precedes the output-state claim, so an invalid input can be rejected
before a nonempty destination is examined. Any returned failure leaves every
destination and guard byte unchanged. The acquire function returns NULL for an
invalid envelope and does not write memory.

The writer preserves RBX, RSI, RDI and R12 with FRAME/unwind declarations; it
uses only volatile XMM0 and volatile scalar registers otherwise. Its424-byte
stack allocation plus four pushes preserves16-byte stack alignment. Queries and
acquire are leaf functions using only volatile registers. There are no imports,
allocators, mutable globals, Java/GPU calls or fallback runtimes.

## Source checks and Root-only machine validation

The six formal files contain the unchanged complete ASM translation unit and
Source/build/fixture path adaptations. Candidate and machine receipts remain in
the isolated ignored667 directories.
The Source tests check explicit nondefault per-draw values for every program,
formal664 packer byte equality, asymmetric matrices, signed zero, fog padding,
signed32 typing, every float lane, incomplete inputs and altered Source layouts
or Java getter provenance. They execute no ASM.

```text
D:/Dev/Python312/python.exe -B -I scripts/vulkan-ui-uniform-source.py --shader-source-verification .boom/vulkan-ui-shader-source-v664-a/formal-source-a/verification.json --output <fresh-source-output>
D:/Dev/Python312/python.exe -B -I tests/vulkan_ui_uniform_source.py --source-verification <source-output/verification.json> --receipt <fresh-source-test-receipt>
D:/Dev/Python312/python.exe -B -I scripts/vulkan-ui-uniform-build.py --source-verification <source-output/verification.json> --tools-dir D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64 --output <fresh-build-plan>
```

Default build execution prepares two ML commands, one DLL link command and the
Native fixture command. It executes none. Root explicitly adds `--execute-root
--native-tests` to build one actual/canonical pair, compare complete nondebug
COFF, link the standalone DLL and run the actual fixture once. Logs, exit codes,
first failure and all before/after input digests are preserved.

The Native fixture is a development host. It compares actual payload bytes
with the original664 CPU packer, checks every float lane against NaN/both
infinities, guards failures and overlap, checks Ready immutability, independent
draw buffers and malformed acquire envelopes. Its Python reference/ctypes code
is not part of the delivered runtime.

## Completed finite validation

Root assembled one actual/canonical pair with two successful ML64 invocations,
compared the complete nondebug COFF, and linked one standalone3584-byte DLL with
one LINK invocation. The comparison covers the object pair; the DLL was linked
once. Publication replays Source and the five Source test groups without
repeating machine builds, linking or Native execution.

The actual standalone Native run passed five groups and1112 writer calls. The
1011 `rejected_unchanged_cases` count covers calls through the fixture refusal
helper, each checking the entire destination and guards. The1112 total also
includes successful writes, separate Ready/overlap checks and32 calls by racing
producers;1011 is not the total count of every nonzero return. Query and acquire
calls are outside the writer-call total.

All seven actual144/192-byte payloads were compared with explicit values packed
by the formal664 CPU reference. Cases include nonsymmetric matrices, fog
padding, signed32 FogShape, finite extremes/subnormals/signed zero, invalid
headers/programs/masks/spans, unchanged output on rejection, disjoint adjacency,
Ready overwrite refusal and independent draw buffers.

Four rounds each raced eight producers for one empty snapshot. Every round
recorded one winner, seven state refusals, the complete winning payload and
acquire checks. The receipt does not record whether the polling `observed` list
was nonempty or whether a reader observed state1. These finite recorded
schedules do not establish exhaustive interleaving coverage.

| Ignored actual validation artifact | SHA-256 |
| --- | --- |
| `vulkan-ui-uniform-runtime-v667-a/machine-a/verification.json` | `626a969a50ee36918c4dc2682d20c9371cfe127dbaf7d87305adc828443f413b` |
| `vulkan-ui-uniform-runtime-v667-a/machine-a/native-tests.json` | `f162e030daa1955ddb8a75375babfea42cc21270035b5279b2d756bde8f604c5` |
| `vulkan-ui-uniform-runtime-v667-a/machine-a/uniform-snapshot.dll` | `792eb12e98522a4ca0b34b36fd704ccd33a7accd3527d6d5a2f5e3a4b1237c30` |

The standalone CPU result does not establish original Java draw/getter
integration, a Vulkan upload, a GUI frame, Minecraft startup or game performance.
