# Immutable program1 Vulkan uniform resource

This candidate implements one small native ASM resource owner for the existing
667 program1 `rendertype_gui` snapshot. It consumes a genuine caller-issued
Ready176 record through `boom_ui_uniform_snapshot_acquire_v1` and captures only
the144 payload bytes. The667 tag is0xEEC1EA81A28DDAF0. Original Ready memory is
never modified. No Java reader, descriptor, shader pipeline, vertex stream,
coordinate transform, render pass, command, submission or GUI draw is supplied.

All production runtime operations are assembly. Python is confined to Source,
build and test orchestration. The Source contract and the finite Root machine/Native receipts below have
been validated separately. They do not provide an original GUI draw adapter.

## ABI1

Names below have prefix `boom_ui_uniform_upload_` and suffix `_v1`. Every call
returns a DWORD status. Owner2048 is eight-byte aligned, initially entirely
zero, fixed-address native RAM owned by the initializing OS thread. Whole owner,
Sidecar2048 and opaque Base4096 spans must be disjoint throughout their lifetime.
The Base pointer is used only for span exclusion, never dereferenced here.
The caller supplies its exact paired Base;Snapshot/Status do not expose a Base
address,so this provider does not claim to verify that pairing at runtime.

| Operation | Win64 arguments |
|---|---|
| init | RCX Owner2048,RDX Sidecar2048,R8 exact opaque Base4096 |
| open | RCX Owner,RDX immutable Ready176 snapshot,R8 exact176 |
| view_acquire | RCX Owner,RDX View128 output,R8D128 |
| view_release | RCX Owner,RDX exact complete immutable View128 |
| close | RCX Owner |
| status | RCX Owner,RDX Status128 output,R8D128 |

The typed-memory contract requires live native spans; numerical range checking
is not an OS memory probe. Output is unchanged on a refused view/status call.
Init refuses nonzero storage. Copying/zeroing a live owner is forbidden. There
is no mutable update, reset, upload-replace or caller-handle import operation.

Status values are0 success,13 invalid data/epoch/packet,31 Vulkan error,
50 unsupported limits/memory/dispatch,87 invalid span/alignment/size,170 busy,
1444 wrong thread and5023 invalid state/exhausted generation. First Vulkan error
and cleanup history remain in owner status. An entry that failed CAS or thread
checks never clears another invocation's active guard.

States are initialized1,ready2,partial-open3 and closed4. A failed open after
child acquisition retains every successful resource and the child for explicit
close retry. No failed output parameter becomes destroy/free/unmap authority.
D44 classifies the currently borrowed session;successful validation of a new
Snapshot clears it and the last VkResult. First/cleanup history remains retained.
Resource and view counters survive close/reopen and never wrap. A successful
close permits a new open generation; it never changes an existing Ready packet.

## Device and immutable buffer

The owner obtains a child and public Snapshot768 through the repaired653 public
lower. It uses only the supplied device/physical-device/instance,resolvers and
copied memory properties. It queries actual `maxUniformBufferRange` from the
pinned x64 Vulkan properties layout and requires at least144. It selects a real
requirements-compatible HOST_VISIBLE|HOST_COHERENT memory type(flags6).

Buffer logical size is144,usage UNIFORM_BUFFER|TRANSFER_SRC(0x11),exclusive.
Actual allocation size and memory-type bits come from the real buffer memory
requirements. Memory binding and descriptor offset are0. Thus descriptor-offset
alignment is satisfied without rounding144 itself; any later arena/dynamic
offset needs separate queried alignment. A noncoherent-memory path is rejected.

The only CPU write happens during open,with no borrowed view or recording frame.
Map output first lands in local stack storage and becomes owned only on result0.
The complete captured144 bytes are copied and unmapped before ready publication.
The owner creates no descriptor set. A later consumer uses range144 and uniform
descriptor type6,and supplies host-write to vertex/fragment uniform-read usage.
Coherent host visibility and successful upload do not prove shader fetch.

Two647 helper functions are projected into this new namespace with full inverse.
`bs_memory` reads the new owner's copied public memory properties. `bs_buffer`
keeps success-gated create/allocate outputs,with explicit requirements validation
and new-owner accounting. Other private647 functions/offsets are not imported.

## Host write ordering

HOST_COHERENT removes the explicit host-cache flush/invalidate requirement;
it does not mean HOST_CACHED or establish execution completion. The 144-byte
667 input capture is ordinary CPU memory, distinct from the Vulkan mapped
allocation. The production upload uses ordinary `rep movsq`, not MOVNT
instructions, followed by Unmap. It does not rely on Unmap as a WC fence.

The legal GPU-handle publication path is View acquisition on the same
fixed OS thread. Every successful View acquisition passes through
`uu_enter` and its `LOCK CMPXCHG`, after the upload copy, before returning
the canonical buffer handle. Intel SDM Volume3A section14.3 documents
that LOCK drains write-combining buffers; see the [official Intel manual](https://cdrdv2-public.intel.com/929359/253668-093-sdm-vol-3a.pdf#page=480).
This existing operation supplies the CPU ordering point in the current
public use chain. Ready state alone is not advertised as an independent
WC publication barrier, and reading opaque handles early is not permitted.
Subsequent queue submission supplies Vulkan's host-to-device dependency
for those available host writes, subject to its [host-write ordering contract](https://docs.vulkan.org/spec/latest/chapters/synchronization.html#synchronization-submission-host-writes).
An optimization using non-temporal stores or a different publication path
must establish its own ordering proof, including SFENCE where required.
The finite Native receipts do not prove every memory type or concurrent
visibility schedule.

## View128 and completion

View128 has magic0x31565555/ABI1/bytes128/flags1. Its QWORD fields are owner16,
lease token24,Sidecar32,child40,device48,session56,base generation64,buffer72,
offset80=0,range88=144,resource generation96 and667 layout tag104. DWORDs112/116/
120/124 are program1,usage0x11,descriptor type6 and reserved0. The output is an
immutable view,not a globally authenticated native handle or a mutable packet.

Only one lease is live. A second acquire returns busy. Release compares every
byte with the owner's canonical packet,then queries public lower status. Wrong,
foreign,stale,repeated or modified packets never consume the live lease. Release
does not edit the caller packet. A view expires when released; every copied view
also expires. No raw Vulkan consumer may keep using a released resource.

The consumer must retain the entire lease from before recording through exact
lower completion or settled abort. Release/close require the same public session
and base generation,current childQ72=0,current frameQ80=0 and healthy idle phase0.
These are the actual Status128 offsets; total registered child countD40 is not
required to be0 because this resource still holds a child. An active call or
USER32 dispatch rejects. Lost-device cleanup permits only explicit public
terminal phase10 with no frame/child; it does not publish bytes or recover a draw.

An outstanding lease makes close busy before any destruction. A pending frame,
guarded recording,timeout/unsettled phase or unfamiliar epoch preserves handles
and child. After legitimate settlement,close unmaps only a successful mapping,
destroys buffer before memory and releases the borrowed child last. A lower
release error retains the child for retry even after already-destroyed resources.
An unfamiliar session never authorizes calls against an old device.

Status128 uses magic0x31535556/ABI1/bytes128. It reports state12,status16,stage20,
VkResult24,first28,cleanup32,lost36,child40,session48,basegen56,buffer64,allocation
bytes72,resourcegen80,live-view-token88,maxUniformBufferRange96,memory-type100,
logical144 at104,usage17 at108,active112,coherent flags6 at116 and tag120.
Status is an owner observation;view/release/close separately query actual lower
epoch. Reading status does not authenticate a handle or establish GPU completion.

## Root-only build and Native fixture

The Source producer renders one full production TU and identical canonical TU.
The Root plan reuses the real653 repaired lower/unchanged Win32 and667 writer
objects. Only the new production TU needs an actual/canonical pair. A separate
test helper object provides real GPU buffer-copy recording/readback and ordinary
error-output injection wrappers. A separately labeled Source-instrumented
resolver variant enables those failures;its complete Source inverse restores
the production TU. It is not the production or GPU-proof object.

Normal Native scope creates its own hidden Vulkan window through the public
lower,borrows the immutable production UBO view,uses a real canonical Frame128
and held Guard192,records HOST_WRITE->TRANSFER_READ,actual `vkCmdCopyBuffer`
for144 bytes and TRANSFER_WRITE->HOST_READ. It releases the guard,requires exact
lower synchronous end completion,and then maps coherent readback memory and
compares all144 bytes. The helper never submits a queue or presents itself.

The requested finite cases include immutable/reopen/refusal/cross-thread/lease
and busy-frame behavior and source-instrumented CreateBuffer/AllocateMemory/
MapMemory failure-output ownership. Fault cases retain real earlier resources
and never count as actual GPU-copy success. The retained Root results below are finite executed evidence. They do not
cover every requested case in the wider test proposal. All first logs/failures
remain retained.

A successful future GPU copy proves copied bytes and those finite lifetimes.
It does not prove descriptor binding,uniform shader fetch,depth/blend/coordinates,
GUI pixels,original Java execution or Minecraft startup.684 GUI state and676
client capture remain separate gates.


## Permanent Source/build/test tools

The provider template is `native/providers/vulkan_ui_uniform_upload_v1.asm.inc`.
The pure renderer is `scripts/vulkan-ui-uniform-upload-source.py`; the Root-only
build planner is `scripts/vulkan-ui-uniform-upload-build.py`. The Native host is
`tests/vulkan_ui_uniform_upload_native.py`, its ASM helper template is
`tests/fixtures/vulkan_ui_uniform_upload.asm`, and finite Source tests are in
`tests/vulkan_ui_uniform_upload_source.py`.

These formal tools find their sibling repository files through their own script
or test paths. They have no fixed dependency on ignored development scripts or
templates. Original/proof artifacts are explicit CLI inputs and may reside in
ignored storage. The Source tests also take `--source-a-template`: the exact
historical pre-fix template is an explicit test input to preserve the complete
two-seam A-to-B check, rather than an eighth installed template or a hardcoded
development-cache path. It is not linked or used as the production provider.

Run from the repository root, with explicit retained artifacts and fresh outputs:

```text
D:/Dev/Python312/python.exe -B -I scripts/vulkan-ui-uniform-upload-source.py --uniform-source <667-Source-verification.json> --output .boom/ubo/source
D:/Dev/Python312/python.exe -B -I tests/vulkan_ui_uniform_upload_source.py --source-verification .boom/ubo/source/verification.json --source-a-template <historical-SourceA-template.asm> --receipt .boom/ubo/source-tests.json
D:/Dev/Python312/python.exe -B -I scripts/vulkan-ui-uniform-upload-build.py --source-verification .boom/ubo/source/verification.json --lower-candidate <653-candidate.json> --lower-verification <653-verification.json> --uniform-machine <667-machine-verification.json> --output .boom/ubo/build-plan
```

The third command only prepares and validates commands/Source. It performs no
assembly or linking unless Root explicitly supplies `--execute-root`. The Native
host likewise requires `--execute-root-native`; it is not invoked by Source tests
or a default build-plan command. Build outputs retain the test-only instrumented
fault Source and its full inverse separately from the production object.

## Executed finite evidence

For the B slice, Root assembled the actual/canonical production pair once, then one copy-helper
object and one Source-instrumented fault object: **four ML invocations** in total.
Two LINK invocations produced a production fixture DLL and a distinct fault DLL.
The production objects have complete COFF equality. These two different DLLs
are not a canonical PE pair, and a duplicate independent relink is not claimed.
Machine verification is SHA256
`539a8109f89b44057db54e33795187323f7f0ab9c0782a1bda93da52a78e1c26`.

Root's finite actual-PE reader joined four new-object placements across those
DLLs, checking their bytes, named relocations, permissions and unwind. The first
reader saw identical constant candidates in production and helper contributions;
its B revision used each object's actual code-to-rdata relocation anchor, while
retaining the existing other checks. No object or runtime Source changed.
The actual-PE verification is SHA256
`6d49811ad0ae51b711b54a78ae44128e89622e1e6bc048567464bc499a2ecf33`.

Native B has four groups: one real production-resource group containing **two
actual GPU copies/readbacks of all144 bytes**, followed by three individually
Source-instrumented ordinary error-output groups for CreateBuffer, AllocateMemory
and MapMemory. Those errors rewrite failure output and prove zero invalid
destroy/free/unmap calls while earlier successful resources are released. They
are not additional real GPU-copy successes. Native verification is SHA256
`f39b0e1b579854cb37ea21ab29de504555b54191121acde270a9c7d55fa541e2`.

The first Native A attempt stopped on the Python host's ctypes.memmove rejection
of bytearray input. Its finally cleanup produced no second error. Native B only
normalizes that host input to `bytes`; its production Source/objects/DLLs and
case protocol were unchanged. No further assembly or linking was needed for
that host correction. The permanent Native test retains those exact B case and
fixture bodies with only import-path rebinding.

The real-copy group verifies immutable667 bytes across two upload-resource
generations, wrong-thread and expired/modified/foreign packet refusal, generation
reuse prevention and guarded busy release/close. A same-owner resource reopen
is not a real lost-device/reopened-lower test. The separate C regression below exercises the current lost classification
across a real lower device epoch, using a controlled error return. Likewise
Source-only capability/limit/memory-type checks are not a complete hardware-fault
matrix. Every fixture owner and hidden window closes through the real public
lower lifecycle in the recorded successful cases.

The publication proves exact production TU/template reproduction and path-only
Source inverses. It does not rerun Native/GPU work. No descriptor is bound and no
shader reads the UBO in these receipts. There is no new GUI pipeline, rendered
GUI pixel, original Java draw, automatic launch integration or game completion.


## Separate controlled lost-reset C regression

After the B machine/Native scope above, Root executed one additional **test-only
helper ML** and **one fault-DLL LINK**, reusing the production and lower objects.
Its machine receipt is SHA256
`4fe9148b99e6a44819b227ed0032c95dbbd160e0b9e309faa0d417158f82f394`.
The production pair was not reassembled and the production DLL was not modified.
All Root tool work for B plus this C test is therefore five ML and three LINK
invocations; the production provider still accounts for only its original two ML.

The single C case tests a **Source-instrumented classification branch** by
returning -4 at the MapMemory call seam. This is not a listed vkMapMemory
driver failure: the [official return-code contract](https://docs.vulkan.org/refpages/latest/refpages/source/vkMapMemory.html)
does not include VK_ERROR_DEVICE_LOST. It tests the provider's current-lost
classification and reset logic, rather than a conforming driver's MapMemory
error behavior or actual device loss. The three ordinary B failure-output
groups remain distinct. The
underlying GPU remains healthy and this open-time failure has no submitted GPU
buffer work. Earlier real buffer/memory resources are released through the real
close path, with zero invalid releases. The test then closes and reopens the
same Base/Sidecar through public APIs, obtaining session/base-generation2 after1,
and reopens the same upload owner without reinitializing it. Current lost changes
1 to0, last VkResult changes -4 to0, and first-error status31 is preserved.
Vulkan may reuse the numeric device-handle value; the actual session/generation,
not pointer inequality, distinguishes these lifetimes. All resources and the
hidden window close normally. C's total real release-call count is5, including
the2 earlier resources released before the reopen.

The C Native receipt is SHA256
`713d41508b9dd4401c4f380712fe741fb657465a79bd79296421d09cdfefec0a`.
It records **zero GPU copies** and does not simulate actual physical device loss
or establish recovery from a failed driver. It is retained separately from B's
four groups/two144-byte GPU copies, rather than added as a third copy. The
permanent build/Native test files preserve B's exact cases; the separate ignored
C regression is not silently inserted into those tools or their counts.
