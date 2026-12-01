# Native original-shader GUI runtime slice

This ASM runtime slice creates a real graphics pipeline using the two existing
664 `rendertype_gui` SPIR-V modules without changing their bytes or expressions.
The producer joins the formal684 forced state/quad-index model and replays the
formal690 resource template to its actual18512-byte provider Source. It does
not reopen the original client archive or repeat the earlier shader compilation.

All production runtime code is ASM. Python prepares Source,builds and fixtures.
Build and Native execution require their explicit Root-only command flags.

## Finite native domain

This is an offscreen native test renderer,with independent RGBA8_UNORM37 color
image usage0x13 and D32_SFLOAT126 depth image usage0x22. Runtime physical-format
queries require color-attachment+blend+transfer features and depth-attachment+
transfer-destination features. Successful image/framebuffer creation is also
required. Unsupported hardware fails;there is no software or legacy fallback.

The forced684 effects are enabled transparency with RGB SRC_ALPHA/
ONE_MINUS_SRC_ALPHA,alpha ONE/ONE_MINUS_SRC_ALPHA,and depth test LESS_OR_EQUAL.
The native profile explicitly selects ADD/ADD,RGBA mask15,depth write enabled,
no culling,CCW front face,disabled stencil/logic/restart,one sample,full positive
viewport and scissor,and explicit RGBA/depth1 initialization of newly owned
targets. These inherited choices are finite caller-supplied native state,not
values inferred from Java shard names or an authenticated original journal.

No negativeOneToOne feature or GL clip-depth conversion is claimed. The fixture
uses original column-major matrices placing clipZ at0.6,0.8 and0.4,within the
native0..w domain,and positive viewport height. The third matrix scales/translates
its quad to the right-bottom quarter. The renderer validates native profile and
actual wholeView identity;the public690 ABI does not reveal matrix bytes,so it
does not independently authenticate that coordinate input domain. Controlled
fixture Ready packets establish the tested domain. Original Java/GL coordinate
equivalence remains false.

The original format is POSITION_COLOR16:loc0 float3/format106/offset0 and loc1
normalized unsigned-byte4/format37/offset12. The literal indices0,1,2,2,3,0 agree
with the actual684 original quad expansion. This finite native geometry is not
a current original Minecraft mesh/vertex issuer.

## Public native ABI1

All names have prefix `boom_vulkan_gui_pipeline_` and suffix `_v1`,except the
immutable `boom_vulkan_gui_pipeline_pool_v1` asset export. Every function returns
a DWORD status. Renderer8192 is fixed-address,eight-byte aligned,initially zero
and owned by the initializing OS thread. Lower owners,renderer,three complete
UBO owners and external native spans must be live and disjoint. This typed
contract is not an arbitrary unreadable-pointer sandbox.

| Operation | Win64 arguments |
|---|---|
| init | RCX Renderer8192,RDX Sidecar2048,R8 exact opaque Base4096,R9 exact exported pool |
| open | RCX Renderer,RDX NativeConfig128 |
| draw | RCX Renderer;one finite three-draw sequence per open |
| resume | RCX Renderer;retry the exact pending stage,without duplicate commands |
| abort | RCX Renderer;settle exact lower frame/guard and retire pixels |
| read | RCX Renderer,RDX RGBA output span,R8 exact W*H*4 |
| close | RCX Renderer;resources/views/child released only after same-epoch settled state |
| status | RCX Renderer,RDX Status128 output,R8D128 |

The opaque Base address is used only for span exclusion. As with690,the caller
supplies the exact Base/Sidecar pair;no public Base-address authentication is
manufactured. No opaque lower,coordinator or UBO-owner fields are accessed.

NativeConfig128 has D0magic0x31435047,D4ABI1,D8bytes128,D12profile1,D16/D20
width/height1..64,D24knownMask0xff,D28RGBA mask15,D32depthWrite1,D36cullNone0,
D40CCW0,D44/D48ADD0,D52packed little-endian destination RGBA,D56depth1 bits,
D60native coordinate profile1,Q64/Q72/Q80 three distinct actual690 owner
pointers,D88/D92viewport origin0,D96/D100viewport extent=W/H,D104/D108scissor
origin0,D112/D116scissor extent=W/H,and Q120zero. Stencil,logic,restart and
sample state are explicit fixed properties of profile1;there is no implicit
inheritance from an unobserved GL context.

## Resources and leases

Open obtains a real public Snapshot768 and a resource child. Before any frame
begins,it calls real690 view_acquire on all three owners,stores complete canonical
View128 packets,and matches their Sidecar/device/session/base-generation/program/
offset/range/layout identities. It creates one immutable descriptor set per view,
with set0/binding0,type UNIFORM_BUFFER6,range144,vertex+fragment visibility.
Descriptor creation/update happens only during open. No sampler/set1 exists.

Six selected647 resource helpers are privately Source-projected with complete
inverse. Depth view/image clones change only the actual image aspect/callee.
No old sampler,shader,geometry,RGB-only blend state or depth-off pipeline is
included. The new render pass and fixed-function state are independently built.
Create/allocate/map outputs use local temporaries before success publication.
Descriptor allocation and count1 pipeline creation retain their command-specific
NULL/valid-output contracts. Partial open retains successful handles/views/child
for explicit close.

The renderer owns one lower frame and immediately obtains a complete canonical
Guard192. It holds that capability across every command. Host-write dependencies
cover geometry and three UBOs. The owned color/depth images transition to transfer
destination,are explicitly cleared,and transition to their attachment layouts.
The single render pass LOADs those defined contents and records three indexed
draws with three different sets. It ends the pass,transitions/copies only its
owned color image to readback,restores color layout,and records transfer-write
to host-read visibility. The WSI image stays in the lower's required layout2;
it is not used as a transfer source or claimed to contain this GUI image.

Record stages distinguish pending begin,guard acquisition,recording,guard
release and end. A retry after recording never repeats draw/clear commands.
Exact lower end success alone publishes read-ready. Timeout/error retains all
resources and view leases. Abort releases the exact guard and settles the lower,
then retires pixels;it never turns an aborted recording into a successful draw.

Close requires no pending stage/guard and matching public session/base generation,
current child/frame0 and healthy idle phase0,or explicit lost terminal phase10.
It destroys descriptor/resource users before returning complete690 views,and
releases its own child last. Unknown epoch does not authorize calls on an old
device. Resource/image layouts are committed only after successful completion.
One new open is required after a completed finite frame or abort to run another
sequence;there is no implicit original render-loop journal integration.

Status128 uses0x31534747/ABI1/bytes128. Fields are state12,status16,stage20,Vk24,
first28,cleanup32,lost36,child40,session48,base generation56,W/H64/68,phase72,
guard76,view mask80,read-ready84,pixel bytes88,pass-active92,frame token96 and
active-call104. Remaining fields are zero. It reports native owner observation,
not GUI/client readiness. Status0/13/31/50/87/170/1444/5023 retain the established
native success/data/Vulkan/unsupported/arguments/busy/thread/state meanings.

## Root plan and pixel reference

Root builds an actual/canonical new renderer COFF pair and links one DLL against
the unchanged653 combined lower,Win32,667 writer and690 upload object. It does
not rebuild those four objects. No independent PE-pair result is claimed.

The Root-only host creates actual667 Ready packets and three690 buffers. Model
view0 places the full quad at z0.6;view1 places it behind at z0.8;view2 places a
quarter quad in front at z0.4. ColorModulators differ for every draw. The fixture
checks all4x4 RGBA pixels against the original fragment multiplication and the
Source684 separate RGB/alpha blend reference,including RGBA8 stores and depth
rejection. Tolerance is one byte per channel. Destination alpha starts at96 and
must change;the behind-draw counterfactual is deliberately distinguishable.

Own-image pixels are the intended finite shader-fetch evidence. They do not
establish presented-screen pixels,arbitrary coordinate equivalence,original Java
callbacks/meshes/state journal,resource reload integration or Minecraft startup.
Root compiled the actual/canonical production COFF pair and linked one DLL.
The separate pending-end fixture compiled one instrumented renderer and one
leaf helper,then linked its own DLL. No independent production PE pair is
claimed. The frozen G production and separate fixture then passed the two
finite Native cases described below,including actual original-shader pixels.

The new records follow the official [blend attachment layout](https://docs.vulkan.org/refpages/latest/refpages/source/VkPipelineColorBlendAttachmentState.html)
and [depth attachment access/stage rules](https://docs.vulkan.org/refpages/latest/refpages/source/VkAccessFlagBits.html).


## Exact frame identity and separate test fixture

Before returning a Guard or calling public lower abort,the renderer requires the
same public session/base generation,its exact child,and its complete nonzero
frame token. A newer frame for the same child is refused and remains owned by
its external caller. If public current child/frame are both zero,only a proven
same-epoch idle or explicit lost-terminal state can retire the local sequence;
that path never calls lower abort and never publishes old pixels.

A begin which has not published its Frame128 may latch its token only in the
immediate public-status observation after this renderer's own failed begin and
only in actual begin-pending phases1/2. Later unknown same-child frames are not
adopted. Resume retries retain the known token and do not duplicate commands.

The separate test builder projects exactly one test-only renderer call from
public lower end to a leaf helper returning1460. This is a controlled pause
before end,not an actual GPU/driver timeout. The test host completes the exact
old frame using real public end,starts a real newer same-child frame,and checks
resume/abort refusal with all128 public Status bytes unchanged and all3 UBO
leases retained. The external caller aborts its new frame;the renderer can then
retire locally without mutating the lower state. Production and its pixel case
always call genuine lower end. The fixture DLL is separate from production.

## Files and developer commands

The single `native/providers/vulkan_gui_pipeline_runtime_v1.asm.inc` template
contains the complete new owner,graphics state,recording and lifecycle code.
The Source producer inserts only the selected old resource helpers/macros and
the two exact existing shader modules/readonly pool. Complete helper inverses
are emitted with the assembled Source. No private lower or UBO layout is used.

`scripts/vulkan-gui-pipeline-runtime-source.py` produces Source only.
`tests/vulkan_gui_pipeline_runtime_source.py` runs the finite pure Source tests.
`scripts/vulkan-gui-pipeline-runtime-build.py` defaults to a two-ML/one-LINK plan;
only `--execute-root` executes it. It reuses the actual repaired653 lower,
Win32,667 writer and690 upload objects and does not rebuild them.
`tests/vulkan_gui_pipeline_runtime_yield_build.py` defaults to the separate
test-only plan;its explicit `--execute-root` adds two ML and one separate LINK.
`tests/vulkan_gui_pipeline_runtime_native.py` requires both machine receipts
and `--execute-root-native`. Its original pixel case and separate ownership
regression are recorded distinctly. These commands are developer tooling and
are not player-facing launcher actions.

The current finite Source suite contains9 groups and13 concrete rejected Source
mutations,including the three scalar-store operand sizes and stale-token guards.
Publication replays must preserve the complete production ASM bytes and both
test-variant sources. No new shader compilation is needed for a path-only replay.

## Recorded Native and machine evidence

The actual G Native run completed successfully with two finite cases:

1. A production4x4 image readback after3 indexed draws using3 distinct immutable
   UBO buffers and3 descriptor sets fetched through the original664 GUI vertex
   and fragment SPIR-V modules. All64 RGBA bytes exactly equalled the independent
   finite shader/blend/depth reference. The allowed tolerance was1 byte,but the
   measured maximum difference was0. The depth0.8 draw was rejected behind0.6;
   the front0.4 quarter-quad blended over the first pass. The resulting RGB and
   alpha distinguish the behind-draw counterfactual from the observed image.
2. The separate controlled-yield fixture externally completed its exact old
   frame and began a newer real frame for the same child. Both stale resume and
   abort refused without changing any of the128 public lower Status bytes and
   retained all3 UBO leases. The external caller settled its new frame;local
   retirement left lower state unchanged and refused publication of old pixels.
   This case is ownership/lifecycle evidence,not a second pixel test or a real
   GPU timeout. Both cases reached their original successful finally cleanup.

The observed left/top RGBA was61,61,68,156;the right/bottom quarter was
54,94,59,181. With depth disabled,the rejected second pass would instead have
produced43,127,40,206 before the front pass. This is a controlled finite scene.

Production actual/canonical pair plus one LINK:
`.boom/vulkan-gui-pipeline-runtime-v691-a/machine-g/verification.json`,SHA256
`293903cd78e11a3f078e6867c798030f61d469e52444d6e4a950bfe0ca7167aa`.
Separate instrumented renderer/helper plus one LINK:
`.boom/vulkan-gui-pipeline-runtime-v691-a/machine-g/yield-a/verification.json`,SHA256
`1823392a1176ccce9c0198e6f0cc148756b89933ac46a2e8026bbaf348e05cd0`.
Native pixel and ownership results:
`.boom/vulkan-gui-pipeline-runtime-v691-a/machine-g/native-a/verification.json`,SHA256
`612f7cb306aa4b2d3b65a345c26fc24dc78ec4446aff0f0ece7b789fa84d6399`.

The finite independent G Source review is
`.boom/vulkan-gui-pipeline-runtime-review-v691-a/review-d-source-g.json`,SHA256
`39daf1ff39b1a44c029c4e4e362a7abfccfba2fe8664c3848ddf9bc03d5e14a7`.
The actual production/yield/helper COFF-to-two-DLL review is
`.boom/vulkan-gui-pipeline-runtime-review-v691-a/review-e-PE-g.json`,SHA256
`4bc058b480113071eed730cff9e9c782e813fb3300a8a69f911626512e6b6e5f`.
It checks complete mapped bytes,relocations,permissions and the actual unwind
records of23 production,23 instrumented renderer and0 leaf-helper functions.
It is a finite review of these two actual DLLs,not an independent PE-pair build.

These final builds comprise2 production ML plus1 LINK and2 separate test-only
ML plus1 LINK. The test build is an instrumented renderer and leaf helper,not
a second canonical production PE. Earlier E Native failures remain preserved
under `machine-e/native-a` and `machine-e/native-b`;they are not successful
rendering evidence. The observation-only host exposed a leaked framebuffer
handle return. G clears EAX only after successful framebuffer publication;
Vulkan error branches preserve their original result bits. The actual executed
F host and its unchanged pixel/reference/ownership logic are preserved by the
formal path publication inverse. No additional Native run is claimed for a
path-only Source replay.

The finite coordinate profile remains controlled native clipZ in0..w with
positive viewport height and explicit native state. Offscreen color/depth/
readback results do not establish presented-screen GUI pixels,original Java
GUI callbacks/meshes/state journals,general OpenGL coordinate equivalence,
resource-reload integration or Minecraft startup. No original Java adapter
has been connected by this slice.
