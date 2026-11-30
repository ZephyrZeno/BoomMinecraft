# Canonical Vulkan record guard

This source extension adds canonical recording admission to the repaired648
ABI2 lower. It records no Vulkan command, creates no GPU resource and performs
no submission, presentation, image transition, Java call or callback. Source
validation is separate from machine/native validation. It is not a record-only
blit renderer or an original client adapter.

The complete combined module is generated from the unchanged635 base,644 frame
source and648 error-output producer. Only one replacement combined object may
be linked; the old combined object cannot coexist with it. The unchanged Win32
object is reused. All original public signatures and ABI2 Base4096/Sidecar2048,
Snapshot768/Frame128/Status128 layouts stay intact, with an explicit `VRG1`
extension stamp in formerly reserved Sidecar bytes. A Sidecar initialized by
the unextended old unit is rejected rather than silently upgraded.

## Two new exports

| Export | Win64 arguments |
| --- | --- |
| `boom_vulkan_frame_record_acquire` | RCX Sidecar2048, RDX const expected Frame128, R8 Guard192 output, R9D192 |
| `boom_vulkan_frame_record_release` | RCX Sidecar2048, RDX const Guard192 |

Both return a DWORD status. Addresses must be eight-byte aligned, fixed-address
live native storage. Input/output spans cannot overlap either complete owner;
acquire's Frame128 and Guard192 must also be disjoint. This is a typed-memory
API, not a sandbox for arbitrary unreadable native pointers. Inputs are immutable
for the duration of each call. Output is unchanged on a failed acquire.

Acquire accepts only the same creating OS thread, attached healthy recording
state3/phase3, exact nonzero current frame and live child. It compares all128
expected bytes with the lower's canonical frame. It also reconstructs and
checks the canonical values against the same fields used by original `vf_begin`:

| Frame128 bytes | Original authoritative source |
| --- | --- |
| 0..15 | magic0x32464B56, ABI2, bytes128, recording1 |
| Q16/Q24/Q32 | Sidecar self/current frame/current child |
| Q40 | Base command bufferQ136 |
| Q48/D56 | Base image arrayQ1080[Sidecar indexD108], bounded by countD248 and16 |
| D60/Q64 | Base formatD240 and width/heightQ232 |
| D72/D76 | COLOR_ATTACHMENT2/2 |
| Q80/Q88 | Sidecar sessionQ72/Base deviceQ96 |
| 96..127 | zero reserved bytes from the original full-frame zero |

Only after every input/realm/size/overlap/canonical check does acquire consume
a sequence, publish its native lease and write Guard192. Its Frame128 output
comes from the checked canonical Sidecar copy, never a blind caller-packet copy.

Release validates a **complete packet**, not a raw integer token. Numeric
sequences can coincide for different Sidecars. The packet's exact owner,
header, token, session, generation, thread, state, reserved bytes and full
canonical Frame128 must match the currently held lease. Release writes no
caller packet. Bad release never consumes the actual lease or unlocks an
unowned in-flight call. The initial pre-ML raw-token release proposal is
superseded by this packet interface.

## Guard192

| Offset | Value |
| --- | --- |
| D0/D4/D8/D12 | 0x31475256,1,192,1 |
| Q16/Q24 | exact Sidecar, guard token |
| Q32/Q40 | device session, Base generation |
| D48/D52 | creating OS thread, active-record-guard1 |
| Q56 | zero |
| 64..191 | exact canonical Frame128 |

The packet is an immutable view; successful release does not mark it inactive.
It expires after release and cannot be reused to consume a newer guard. A zero
pointer is an error, an all-zero packet is not a valid guard, and releasing an
already-released packet is not success.

Guard sequences run1 through0xFFFFFFFE. Token construction is
`0xA700000000000001 | (sequence << 16)`. Exhaustion and zero next-sequence reject
before output or lease publication. The sequence never resets on ordinary
attach/detach or Base close/reopen. Its lifetime is one initialized Sidecar and
its attach/detach history. There is no claim of global uniqueness after a caller
illegally clears/recreates an owner at the same address. Full-packet owner and
epoch checks are required even when numeric tokens match.

## Reservation and error ownership

While a guard lives, the shared `vf_enter` path returns busy170 for begin, end,
abort, attach, child acquisition/release, close and pump. Recursive acquire
also returns busy before reading its packet arguments. The attached Base's
existing active reservation independently rejects legacy open/close/clear/
present; its pump route reaches the guarded Sidecar. Existing initialization
requires entirely zero owner storage, so it cannot erase a live owner. Read-only
status remains available and reports the original recording phase.

Release bypasses only the live-guard rejection. Its entry preserves the
original header, OS-thread, dispatch-depth and CAS ownership protocol. A failed
CAS or foreign-thread call cannot clear another invocation's active flag. After
acquiring its own short call guard, release checks current frame/child/session/
Base generation and canonical frame again before clearing its six live-lease
QWORDs. It leaves the command buffer, frame token, child, image layouts and
frame phase unchanged. End/abort becomes admissible only after exact release.

Typical errors are invalid-data13 for a bad domain/canonical packet, invalid-
parameter87 for span/alignment/size/NULL errors, busy170 for a live reservation
or reentry, wrong-thread1444 and invalid-state5023. Error ordering follows the
entry protocol; for example busy rejects recursive acquire before dereferencing
invalid packet arguments. Status/stage diagnostics may change, but Vulkan
result, first/cleanup history and actual live lease are not fabricated away.

Sidecar extensions are Q176 next sequence; Q184 live guard; Q192 frame;
Q200 child; Q208 session; Q216 Base generation; D224 thread/D228zero;
D232 `VRG1`/D236version1. Bytes240..255 remain reserved. These cells were unused
by the original Sidecar source. No existing Frame or child-table cell is reused.

## Source producer and machine handoff

`scripts/vulkan-record-guard-source.py::assembly` takes explicit original base,
frame and guard text plus the frozen frame/error producer modules. It first
renders the complete648 repaired module, applies three exact seams and appends
the new fragment before END:

1. `vf_header` checks the extension stamp/version.
2. `vf_enter` rejects a live guard after its existing dispatch check, before CAS.
3. Sidecar init initializes the monotonic sequence and extension stamp.

The inverse restores the whole original648 module, including repaired Vulkan
output ownership, old Sidecar and optional legacy bridge. The repaired base
prefix and every other original Sidecar function are source-identical. New
release entry is mechanically compared with old `vf_enter` and may bypass
only the added live-guard check. The finite source producer pins the fragment
and old Sidecar identities; it is not an arbitrary assembly correctness checker.

```powershell
python scripts/vulkan-record-guard-source.py --legacy-signatures --output .boom/record-guard/source
python tests/vulkan_record_guard_source.py --receipt .boom/record-guard/source-tests.json
python tests/vulkan_record_guard_native.py --prepare-only --source-verification .boom/record-guard/source/verification.json --output .boom/record-guard/native-plan
```

These commands only project source or validate source rules. They do not run
ML/LINK/native/GPU. Generated actual/canonical ASM is identical. Source proof
flags `machine_verified` and `native_verified` remain false.

Root's machine candidate supplies `record_guard_abi` equal to the source API,
`old_combined_object_linked:false`, `source_handoff` referencing the source
verification artifact, and exactly two units: the new combined module and old
`win32-hidden-window-owner`. Machine verification requires exact candidate,
complete COFF/PE equality and input preservation. The runner rejects a different
production source/ABI; it assembles only its own helper and reuses production
objects. Full physical review must separately map changed-function offsets and
retained internal branches, preserve unaffected code/data/relocs/unwind, and
check the new nonleaf frames.

## Native scopes prepared for Root

`tests/vulkan_record_guard_native.py` defaults to controlled metadata. Its ASM
helper explicitly constructs mock Base/Sidecar/Frame data, including the
unreachable GPU dispatch table. Any negative guard reaching that table records
a permanent failure and never forwards fabricated handles to a real driver.
Mock-only corruption setters admit only the most recently registered mock
owner; real GPU instances never use them. This is metadata/guard evidence,
not proof those mock handles are Vulkan objects or a completed owner lifecycle.

Prepared cases cover full Frame/Guard corruption; exact/partial span overlap;
failed output/sequence preservation; every lifecycle admission; equal-sequence
cross-owner packets; old same-owner sequence; epoch/child/thread/canonical
inconsistency; an already-active CAS or dispatch owner; counter exhaustion;
old stamp rejection; foreign-thread rejection; four OS-thread independent
owners; and eight nonvolatile Win64 GPRs through a native call probe.

Optional `--scope real-frame` or `all` additionally uses the inherited public
lower to create its own hidden HWND, acquire a real Frame, guard/release it,
abort, detach and close. It reopens the same Base/Sidecar without clearing them
and rejects the old-session packet. There is no renderer draw or readback.
The new guard invokes no GPU API; inherited acquire/abort may perform their
normal synchronization/drain work. Neither scope is an original Java frame.

```powershell
python tests/vulkan_record_guard_native.py --candidate <candidate.json> --verification <verification.json> --validate-inputs-only
python tests/vulkan_record_guard_native.py --candidate <candidate.json> --verification <verification.json> --output .boom/record-guard/native-control
```

Only the designated machine/native owner runs these after source freeze. Native
execution has a90-second owned child boundary; production instructions are
never patched. Failed cases remain failures and do not clear opaque state to
manufacture cleanup. Initial source-only receipts retain their original preparation scope. The
completed machine/native evidence is listed below.

The later record-only renderer, immutable per-draw descriptors, dynamic resource
registry, LOAD/alpha evidence and deferred Java command journal remain separate
work. In particular original poll/replay/swap ordering still cannot be replaced
by a thin immediate blit/end bridge, and no GLCapabilities or OpenGL fallback is
introduced here.


## Completed finite validation

The frozen B source passed21 source cases. Root built one actual/canonical
combined pair and two identical whole PEs, reusing the old Win32 objects.
Independent physical review preserved56 unmodified functions (15,224 bytes),
all36 old unwind records, readonly data and semantic relocations. The three
seams permit only the declared insertions; the five new routines are two
volatile-only leaves and three aligned FRAME procedures.

Root's one `--scope all` execution passed14 cases and309 production requests.
Full packet corruption, equal-sequence cross-owner use, old same-owner packets,
thread/epoch/CAS/dispatch boundaries and exhaustion preserve the actual lease.
Four OS threads use independent owners. Controlled metadata reaches no GPU
dispatch; the separate real-HWND cases acquire a real public Frame, guard it,
release/abort/close all resources and reject an old packet after reopen.
These tests do not draw shaders or execute a Java adapter.

Root separately linked the unchanged647D renderer/helper objects with this
lower (four LINK calls, zero ML). Its unchanged full13-case/817-request native
suite passed, including original SPIR-V draw/present, independent RGBA image
pixels, row ordering and alpha123. Its matrix stays separate from14/309.
Presented swapchain pixels are not read back, and the lower's entire historic
fault-injection matrix was not rerun. The preliminary composition metadata
alias failure occurred before LINK and remains recorded; a fresh composition
uses a fully invertible `source_inverse` alias with the original machine
candidate unchanged.

The guard and renderer remain native components. A record-only renderer,
canonical dynamic texture issuer, per-draw immutable descriptors, real LOAD
content proof and deferred original Java command coordination are pending.
The current366-object game graph links none of these graphics components;
full Minecraft client/world startup and game performance remain unverified.
