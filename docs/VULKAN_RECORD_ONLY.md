# Canonical journal and record-only Vulkan blit

This new standalone ASM provider implements a finite native coordinator,
immutable source issuer and record-only `blit_screen` child. It consumes the
final653 `VRG1` Guard192 and ABI2 Snapshot768/Frame128/Status128. It is separate
from the647 renderer and links no old647 object or private symbol. Historical
653/647/641 sources, ABIs and receipts are unchanged.

The first implementation records into the actual acquired swapchain image. It
does not accept caller images, descriptor handles, device functions, arbitrary
logical FBOs, caller content flags or caller render-pass flags. Original Java
render command adaptation and deferred poll/replay/swap integration remain
uninstalled. It does not accept original Minecraft startup or GUI equivalence.

## Why the coordinator holds the whole guard

The lower guard authenticates the canonical frame, command buffer, image,
device and epoch. It does not authenticate render-pass state or defined LOAD
contents. A renderer releasing its guard between draws cannot independently
prove who recorded commands in that interval.

The coordinator therefore acquires one persistent exact Guard192 immediately
after its own lower begin and keeps it until explicit finish/abort seals all
recording. The coordinator's private journal and resource registry are the only
issuers. Renderer calls lock their own owner, then the coordinator, and borrow
that coordinator-owned capability. Foreign lower mutations/guards remain busy
throughout the interval, including between separate renderer calls. Each draw
may begin/end one private LOAD render pass; no public entry accepts an arbitrary
in-pass operation. `pass=1` is published before the draw's first pass command and
cleared only after its own `vkCmdEndRenderPass` returns.

This is a typed native ownership contract, not a sandbox against arbitrary
native code calling raw Vulkan functions, mutating owner memory or stealing
private handles. All owner blocks, inputs and output memory must stay live at
fixed addresses; inputs are immutable during a call. Only the owning component
may access its mutable cells and guard packet. The coordinator owns exclusive
command-buffer recording until sealing. Foreign Java/native code cannot be
added to that recording interval without a new authenticated issuer path.

## Public signatures

Every entry returns DWORD status. Owners are eight-byte aligned, caller-owned,
initially entirely zero16384-byte blocks. The supplied opaque Base4096 pointer
in coordinator init is the exact Base originally paired to the Sidecar. It is
retained only for full-span exclusion; this provider never reads Base fields.

Distinct owners must be nonoverlapping for their entire lifetime, starting at
initialization. Init can exclude current registered owners; it cannot discover
other unregistered caller allocations. Open rechecks its whole block against
current registrations and requires entirely zero unissued ticket storage before
resource calls. Collect accepts only empty0, prepared1, completed4 or aborted5
states; possible-command2, recorded3 and unknown values reject before handle
dereference/destruction. Adversarial overlapping-initializer tests cover those
fail-closed branches. They do not establish global native memory isolation.

| Export suffix | Win64 arguments |
| --- | --- |
| `record_coordinator_init` | RCX Coordinator16384, RDX Sidecar2048, R8 exact opaque Base4096 |
| `record_coordinator_open` | RCX Coordinator |
| `record_coordinator_begin` | RCX Coordinator, RDX Frame128 output, R8D128 |
| `record_coordinator_seed_rgba` | RCX Coordinator, EDX packed little-endian RGBA8 |
| `record_coordinator_finish` | RCX Coordinator; exact retained lower end; retry resumes |
| `record_coordinator_abort` | RCX Coordinator; exact retained lower abort |
| `record_coordinator_retry_release` | RCX Coordinator; exact saved packet only |
| `record_coordinator_close` | RCX Coordinator; zero renderers/frames/guards required |
| `record_coordinator_status` | RCX Coordinator, RDX Status128 output, R8D128 |
| `blit_record_init` | RCX Renderer16384, RDX Coordinator, R8 exported immutable pool |
| `blit_record_open` | RCX Renderer, RDX immutable Config64 |
| `blit_record_prepare` | RCX Renderer, RDX immutable expected Frame128, R8 Request128 output, R9D128 |
| `blit_record_draw` | RCX Renderer, RDX expected Frame128, R8 issued Request128, R9 Receipt96 output |
| `blit_record_retry_release` | RCX Renderer; recover only its associated coordinator's retained packet |
| `blit_record_collect` | RCX Renderer; retire completed/aborted or unused tickets |
| `blit_record_close` | RCX Renderer; collect targets, destroy descriptors/source, release resource child, unregister |
| `blit_record_status` | RCX Renderer, RDX Status128 output, R8D128 |

All names have prefix `boom_vulkan_`. The constant export is
`boom_vulkan_blit_record_pool`; its actual/canonical original641 shader bytes,
POSITION vertices and six original UINT16 indices come from the existing
source-bound shader model. Config64 is the unchanged finite647 native source
configuration: magic0x31434242/version1/bytes64/flags0, D16/D20 source W/H,
D24/D28 private auxiliary target W/H, Q32 source pixels, Q40 exact W*H*4,
D48 finite profile0x7F, D52 nearest/clamp profile1 and Q56zero. Source pixels
are copied into owned coherent staging memory before open returns. The661
wrapper additionally requires the source span to be eight-byte aligned and
disjoint from all registered owners and lower control blocks.

The imported647 resource projection currently retains that resource owner's
auxiliary0x13 target/readback allocation and second pipeline. The661 draw path
does not use those extra resources, read them back, clear them or infer pixel
results from them. Removing those allocations is a separate bounded change.

## Genuine LOAD and immutable source admission

Begin alone creates no content proof. The separately requested
`record_coordinator_seed_rgba` records an actual COLOR_ATTACHMENT2 ->
TRANSFER_DST7 barrier, full image RGBA clear and transfer-write -> color
read/write barrier into the canonical command buffer. Only that completed void
command sequence marks the current full rectangle as seed-issued. It is legal
once, before draws, and cannot replace an original framebuffer clear without
source adaptation. It is not hidden inside `blit_record_draw`.

Prepare authenticates the complete current Frame, source registry, seed-issued
rectangle and pass-outside journal before issuing one monotonic full128-byte
Request. Draw compares all128 bytes with the retained issuer packet, then
rechecks the current owner/generation/frame/child/session/extent. The only
destination is the exact current WSI image. Source allocation comes from this
component's own distinct `vkAllocateMemory` output; WSI owns swap allocation.
Their image handles are also explicitly nonidentical. No external allocation
or subresource alias is admitted.

Each renderer owns one immutable RGBA8_UNORM37 source, immutable descriptor,
original shaders/quad/index data, private pipeline layout and pipelines. On its
first recorded use, the source undergoes the original host-upload dependency,
UNDEFINED -> TRANSFER_DST upload and transfer-write -> fragment shader-read
transition. Registry state2 is a same-frame intent, pinned to that exact serial;
only exact successful synchronous end commits state1. A pending source can be
sampled again in that same frame. Abort or unknown retirement poisons a pending
source state3; later prepare rejects it until close/open creates a new native
source generation. Previously committed read-only sources stay committed.

No descriptor updates occur in prepare/draw/finish/retry/collect. A second
source requires a different renderer owner and descriptor. Multiple owners can
record consecutively into one canonical frame; their per-draw view/framebuffer
pairs remain alive independently. Up to16 tickets per renderer,64 ordered draws
per frame and16 registry slots are admitted. The lower itself admits16 total
children, including the coordinator, so at most15 simultaneously opened
renderers are usable. Exhaustion returns an error; it never truncates commands.

The unchanged finite render pass uses LOAD/STORE, initial/final
COLOR_ATTACHMENT2, samples1 and color mask7. Original negative viewport,
stride12, six UINT16 indices, blend off and depth test/write off are preserved.
The external dependency includes transfer/color writes and destination color
read/write, covering seed-to-LOAD and consecutive LOAD passes. Destination alpha
is retained by RGB-only writes; it is not assumed255. This native swapchain
scope has no presented-image pixel readback proof.

## Error outputs, receipts and retirement

All typed packet spans and pairwise exclusions precede packet dereferences and
commands. All fallible image-view/framebuffer creation precedes the first
command. Their outputs land in private stack temporaries and publish ownership
only on VkSuccess. Partial unrecorded resources roll back framebuffer before
view. The selected original647 resource helpers retain the valid/NULL pipeline
and descriptor-allocation exceptions.

Immediately before possible first commands, each draw publishes its journal,
source pin and state2. No later path can discard or re-record that ticket.
Void Vulkan recording return is not GPU completion. Receipt96 contains only
`commandsRecorded=1`; its submission/presentation/pixels flags stay zero. Its
header is0x31525242/version1/bytes96/flags1; Q16 renderer, Q24 ticket,
Q32 coordinator, Q40 frame serial, Q48 frame token, Q56 source resource child,
Q64 session, Q72 Base generation, Q80 one-based draw order, D88 recorded1,
D92 completion flags0. Receipt publication does not release the coordinator's
guard or report successful submission.

Finish/abort seal recording before releasing the exact persistent packet. A
failed release retains packet bytes, guard-held state, source pins and targets,
and stores cleanup error separately from the first error. Explicit retry only
releases that saved packet; it never draws, begins/ends a frame or publishes a
new draw receipt. Recording cannot resume after sealing, even when retry works.

Only an exact retained child/frame call succeeding in synchronous lower end
commits source upload visibility and marks draw references completed. A timeout
keeps the lower phase, source pins, descriptors, views and framebuffers alive.
Retry resumes that same lower end. Abort poisons pending uploads even when
lower cleanup completed; it never publishes successful draw pixels.

An externally advanced/newer frame is never ended or aborted. Same-epoch public
idle may retire unknown references, with poison and an error, but cannot commit
content or successful execution. Foreign device/session replacement rejects
before any call through an old device. Collect requires both coordinator idle
and the exact public lower idle (or explicit terminal lost/no-frame phase10),
and rejects unretired state2/3 tickets. Framebuffers precede views; descriptor
pool/layout, source resources and resource child close after every target
reference. The coordinator child closes last.

## Source and machine handoff

The new source producer calls the existing647 source model validator against
the exact641 manifest and actual/canonical SPIR-V. It projects22 selected647
resource functions into a private embedded Resource4096 namespace, stores all
original source and complete inverse pieces, and excludes the old full draw,
begin/end/resume/abort paths. The original nine-command LOAD template and source
upload body have exact inverses. No old private helper becomes an import.

Only new formal files are intended: `native/providers/vulkan_record_only.asm.inc`,
`scripts/vulkan-record-only-source.py`, `scripts/vulkan-record-only-machine.py`,
`tests/vulkan_record_only_source.py`, `tests/vulkan_record_only_native.py` and
this new document. No existing source input is rewritten. B additionally revalidates complete renderer spans against current registrations at open, checks all unissued ticket bytes are zero before resource acquisition, and rejects unknown collect states before reading a GPU handle. These fail-closed checks cover overlapping initializers that ran before either renderer registered.

The source branch interpreter runs integer admission/issuer/retirement paths
from actual generated ASM against explicitly controlled metadata callbacks.
Any GPU dispatch reached by that interpreter is a permanent failure. It is not
native or GPU evidence. Its18 groups include complete Frame/Request corruption,
span bounds, resource realm, pass/seed refusal, sequence exhaustion, thread/CAS,
stale/single-use tickets, rollback retention, timeout/abort and exact packet
recovery. Five negative source mutations are rejected separately. The finite
producer pins exact templates; it is not a general ASM correctness checker.

Root's paired machine driver assembles only this new object twice and links it
with the existing exact653 combined lower and old Win32 object. Whole normalized
COFF and complete PE equality, input preservation and symbol catalogues are
separate from source/native evidence. Independent physical review of new FRAME
procedures and retained projection relocations remains a distinct check.

The root-only native runner assembles only test loader delegates and the
inherited eight-nonvolatile-GPR probe. Delegates resolve real Vulkan functions
through the actual instance/device resolvers and tail-forward real calls,
counting clear/CB/pass/descriptor/draw/submit/present. Ordinary create errors
inject local poison outputs without forwarding them to Destroy. Wait delegates
inject one `VK_TIMEOUT` for an actual pending submit/present operation; a later
retry forwards the wait to the real driver. This is controlled fault injection,
not evidence of a naturally occurring GPU timeout.
The optional owned-packet corruption group touches only this test coordinator's
saved Guard192, restores the exact complete192 bytes from the same live lease
and confirms explicit release retry records no commands. It changes no lower
opaque lease/dispatch field or production instruction.

Native stages run within an owned90-second worker. Failures preserve logs and
the original frozen candidate. No valid login, Java callbacks, VM heap, other
launcher or existing world is accessed. The tests use their own hidden HWND.
They establish component recording/submission/present-resource completion only;
there is no swapchain pixel readback or original-game frame acceptance.

## Primary Vulkan contracts

The LOAD layout restriction is defined by
[VkAttachmentDescription](https://docs.vulkan.org/refpages/latest/refpages/source/VkAttachmentDescription.html).
Ordinary descriptor writes can invalidate already-recorded command buffers;
this provider instead keeps descriptors immutable, following
[vkUpdateDescriptorSets](https://docs.vulkan.org/refpages/latest/refpages/source/vkUpdateDescriptorSets.html).
Explicit producer/consumer barriers follow
[vkCmdPipelineBarrier](https://docs.vulkan.org/refpages/latest/refpages/source/vkCmdPipelineBarrier.html).

Only the original `blit_screen` shader profile is closed. `rendertype_gui`,
`rendertype_gui_overlay`, `position`, `position_color`, `position_tex`,
`position_tex_color` and `rendertype_text` remain unsupported. Dynamic Java
RenderTarget textures, same-frame rendered producers, resize/delete/reload,
logical destination FBO selection, observation/flush semantics and the original
poll/replay/swap adapter require new source-bound issuer paths. No OpenGL/WGL
fallback, JVM fallback or fake success is introduced. Full Minecraft client,
world startup and game performance remain unverified.

## Completed finite validation

The published B provider passed18 source groups, paired actual/canonical
assembly and linking, and an independent Source/physical review. The review
maps all65 procedures,55 unwind records, semantic relocations and all three
production objects into the actual DLL. The combined guard lower and Win32
object are reused unchanged; the old647 blit object is not linked. The actual
and canonical COFF and complete DLL bytes match. Application imports are
KERNEL32/USER32; Vulkan functions are resolved through the existing system
loader path, with no OpenGL/WGL bridge.

Root's single B `--scope all` native run passed8 groups and190 production
interface requests on a real GPU with an owned hidden HWND. Two immutable
source owners record ordered LOAD draws into one canonical frame. The draw
interval records no implicit clear, descriptor update, command-buffer end,
submit or present; the coordinator performs one end/submit/present. Reusing a
committed source adds no upload. The same finite matrix covers64 complete
packet DWORD corruptions, local-output OOM poison, submit/present-fence timeout
resumption, retained exact-packet release, first-upload abort poison and the
two distinct post-init overlap rejection paths.

The initial A run's7 groups/179 requests remain historical evidence. A later
review found that pre-registration owner overlap could bypass the open check
and pollute unissued ticket storage. B rechecks the full owner span before
resource creation, requires untouched ticket storage and refuses unknown
collect states before interpreting any handle. The real B regressions exercise
both the late span check and the earlier polluted-ticket check; they do not
clear malformed metadata to manufacture a successful close. Different owner
blocks remain subject to the full-lifetime nonoverlap precondition.

Only two complete control functions differ between A and B. B requires a new
paired production build. Its unchanged native helper objects are reused with
two new LINK operations and no new helper ML; both final fixture DLLs contain
the B production object. A's known finding and successful finite tests are
retained separately rather than relabeled as B validation.

Publication replays source generation and all18 source groups through the
formal paths. The six complete ASM spans from the ignored source, formal
source and assembled actual/canonical inputs are byte-identical. The published
native runner is also byte-identical to the runner actually executed. This
path-only publication reuses the verified B objects and native run; it does
not claim another machine or GPU execution.

| Retained B artifact under ignored project storage | SHA-256 |
| --- | --- |
| `machine-a/verification.json` | `16b61a4b080f4cd23bb2b571afac76c9215c3b140bc3b6d7237da8ffc49f1e74` |
| `native-a/verification.json` | `eb1c3ca026b60bb1f514c979b578efee4ba0b9514bb1dece9d1a01e2c8f7fa5e` |
| `formal-source-a/verification.json` | `f99d587198d8407eb93cb3b574954d8eb43c47aa73eb071f9ab3b71a217fe54d` |
| `formal-equivalence-b.json` | `2a64ada7e72d9c29cbcca67b273afc25f6781060f2454c0f1988f1ca334e424e` |

These files are under `.boom/vulkan-record-only-implementation-v661-b`.
Independent review is `.boom/vulkan-record-only-review-v661-b/machine-review-b.json`,
SHA-256 `4add793dbacfa871b457bb8f2d9001ec9869d8b97c1d51a83353ee7952c8daed`.
The separate `native-post-review-b.json` in that review directory has SHA-256
`bdc07520f5e04b744c4c28f20f7b15207cdfcf0c829115f1175b048a55b5b149`.
It checks the successful worker boundary, all four native fixture/production
objects in the actual test PE, unchanged production instructions, real-driver
forwarding and the precise8-group/190-request scope without rerunning Vulkan.
This scope includes no pixel readback, Java adapter, original GUI or game
performance measurement. The current373-object initialization image still
links no graphics object.
