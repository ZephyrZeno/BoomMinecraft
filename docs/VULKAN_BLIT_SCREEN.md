# Original blit_screen renderer child

This assembly component uses the original1.21.1 `blit_screen` vertex/fragment SPIR-V built by the641 source tool. It uses the original four POSITION float3 vertices, stride12 and six indices `[0,1,2,2,3,0]`. It is a finite native draw component. The original Java render-call adapter, resource-pack lifecycle and client frame remain separate work.

The635/638/641/644 files are unchanged inputs. The renderer obtains a644 child and public DeviceSnapshot768, records through public FrameLease128 and calls the public begin/end/abort/status/child-release exports. It never reads or writes the opaque lower/base, submits a queue, presents directly or destroys a borrowed device. It creates no window.

## Finite source and coordinate contract

The original `RenderTarget.e(IIZ)V`, Code SHA `86295aba6ba45ceb64eecfa3a7ed5e6dc6acac6510161816aec92840ea214ae2`, sets RGB write/alpha preserve, disables depth and depth writes, and disables blending on the true boolean branch. This initial profile admits that explicit disabled-blend state only. The false branch's inherited blend state is unsupported. No sampler, sRGB, scissor or arbitrary GL capability is invented.

The native profile uses RGBA8_UNORM texture data, nearest filtering, clamp-to-edge, one mip and one sample. It uses triangle-list topology, no culling, no depth/stencil operations and color-write mask7. Descriptor set0/binding0 is the original `DiffuseSampler` combined image sampler. There are no uniforms or push constants. Original shader bytes and arithmetic are unchanged.

Input texture byte row0 is explicitly the original GL logical bottom row. The unchanged shader computes its original POSITION/UV mapping. A Vulkan negative-height viewport `(x=0,y=H,width=W,height=-H)` maps logical bottom to framebuffer bottom without editing the shader. Raw own-image readback row0 is Vulkan image top, so asymmetric texture expectations reverse source rows. Physical device API, actual image/framebuffer/viewport dimensions and floating viewport bounds are queried through public snapshot GIPA; dimensions are not guessed.

Destination alpha is defined before the LOAD draw. The finite native caller explicitly requests an RGBA destination initialization color. The component clears its owned target and the real acquired swapchain image to that color, then records the original RGB-only blit. A transfer-write to color-read/write image barrier and render-pass external dependency make initialization available to the LOAD. This controlled precondition does not claim that arbitrary existing original Java framebuffer contents are connected or that clearing is an original blit side effect.

The readback target is a separate RGBA8 image with usage `COLOR_ATTACHMENT|TRANSFER_DST|TRANSFER_SRC`0x13. The swapchain stays644's0x12 and is never read as a transfer source. Own-image pixels and real swapchain draw/present are distinct evidence.

## Native ABI1

All mutators return DWORD status and require the same creating OS thread. Renderer4096 is caller-owned, zero-initialized, fixed-address native storage. No managed references, Context32, Java callbacks or game root spans are introduced. Native input/output spans are a typed memory contract, not an arbitrary-pointer sandbox.

| Export after `boom_vulkan_blit_screen_` | Win64 inputs |
|---|---|
| `init` | Renderer4096 RCX, attached644 Sidecar RDX, exact readonly BLSP128 R8 |
| `open` | Renderer RCX, Config64 RDX; acquire one child, allocate/copy/create resources; no GPU submission |
| `draw` | Renderer RCX, packed destination RGBA DWORD EDX; own begin, record and end |
| `resume` | Renderer RCX; retry existing begin/end phase without duplicate recording |
| `abort` | Renderer RCX; settle the public lower's frame and retain resources on failure/timeout |
| `read` | Renderer RCX, output native RGBA byte span RDX, exact byte count R8; completed owned target only |
| `close` | Renderer RCX; busy with a pending frame; destroy owned resources, release child last |
| `status` | Renderer RCX, Status128 RDX, R8D128; bounded read-only state |

`boom_vulkan_blit_screen_pool` is immutable generated data, not a caller-created function-address pool. BLSP128 has magic0x50534c42/ABI1/bytes128/profile1, Q16/Q24 vertex SPIR-V pointer/bytes, Q32/Q40 fragment pointer/bytes, Q48/Q56 original vertex/index pointers, D64..92 values4,12,6,UINT16(0),finiteFlags0x7f,sampler1,format37,reserved0, and96..127 source-model SHA256 bytes.

Config64 has D0magic0x31434242,D4ABI1,D8bytes64,D12zero; D16/D20 texture dimensions1..4096; D24/D28 owned-target dimensions1..4096; Q32 native RGBA input and Q40 exact `4*textureW*textureH` length; D48 exact flags0x7f; D52sampler1; Q56zero. Flags record disabled blend, RGBA8_UNORM, source-row0-bottom, explicit destination initialization, depth off, depth-write off and RGB-only writes. Unsupported flags/profiles are rejected before child/resource creation. The input is copied synchronously into an owned coherent upload buffer; no caller pointer is retained.

Renderer private state starts with magic0x31534c42/ABI1/bytes4096/state, thread16/active20/status24/stage28/Vk32/first36/cleanup40/lost44/self48/Sidecar56/pool64/child72/session80/base-generation88/device96. Owned resource handles104..304 are private to this provider. Dispatch45 begins512. Public snapshot copy occupies1024..1791, public current frame1792..1919 and lower status1920..2047. No caller modifies any private cell.

Status128 header is magic0x31515342/ABI1/bytes128/state. DWORDs16..36 are status,stage,VkResult,firsterror,cleanuperror,lost. Q40/Q48/Q56 are child/session/base generation. D64..80 are destination W/H, texture W/H and pixel-byte count. D84/D88 are committed texture/owned-image layouts; D92/D96/D100 are pending, renderer pending phase and graphics-submitted evidence. D104 is readback-ready; Q112 is successful draw count; D120 is active, all remaining bytes zero. State1 is initialized,2 ready,3 recording/in flight,4 closed and5 retry/retired.

## Resource and failure lifetime

The child keeps the borrowed device alive through shader-module, pipeline, descriptor, sampler, image, framebuffer, upload and readback destruction. Modules and geometry are source-bound; the texture is immutable within one open session. Close with a pending frame returns busy. Other failures retain the acquired child and tracked resource handles for an explicit close retry.

Open copies native RGBA bytes and creates resources but does not upload or submit work. First draw records texture upload in the actual644 frame. Texture layout5 and owned target layout2 become committed only after real completion. QueueSubmit-not-enqueued/EndCommandBuffer failure followed by abort preserves the prior layouts. Later retries cannot mistake recorded transitions for executed ones.

Pending lower phases4/5/6/8 establish graphics submission, retained through drain retries. End success proves completion; abort success settles a submitted or unsubmitted frame according to its public phase/outcome. Lost contents are poisoned and never published as pixels. A successful abort may retire real GPU work but does not become a successful original draw/readback result. Transient swapchain framebuffers/views remain alive until that proof; they are destroyed before reuse or child release.

Before resume/end/abort, the public lower's current child and exact nonzero frame token must equal this renderer's retained pair. After this accurately bound call succeeds, the lower normally clears both tokens; that success is the completion evidence. A different child, a newer frame for the same child, or an externally consumed token retires the renderer with status13. It does not consume the new frame, commit unknown layouts or publish pixels. Resources remain held while any new lower frame is active.

Submission evidence also requires the renderer's complete-record intent2. A lower submission after its begin is still pending (intent1) or its resource/record setup failed (intent3) does not prove this renderer's upload or target transitions executed. External advancement of those same-token states is retired too.

A retired renderer can close only after public status in the same session/generation reports child0/frame0/phase0, or the explicit lost terminal phase10 with no frame. That terminal evidence permits resource destruction and child release, without claiming which old recording executed or reusing its layouts. An external device/session replacement while the renderer still owns its child violates the lifetime contract: the renderer rejects it and never calls an old device. Such an unknown epoch is not manufactured into a cleanup success.

New child acquisition synchronizes the current lower device-loss classification immediately, before later initialization can fail. It retains lifetime first/cleanup history. Each attempted lower begin/end/abort also copies that operation's public `VkResult` diagnostic; a status query alone does not erase a direct resource-creation failure.

The renderer never substitutes QueueWaitIdle/DeviceWaitIdle for presentation proof. The644 lower retains separate acquire/render semaphore, submit fence, maintenance present-fence and release-image obligations. Resource cleanup uses only the public lower lifetime, never private counters.

Vulkan runtime-error outputs are not ownership receipts. All create/allocate/map outputs first land in local temporary storage; only result0 publishes a handle or mapped pointer into the renderer. A failed call may overwrite its temporary with poison and still must not cause Destroy/Free/Unmap of that value. `vkCreateGraphicsPipelines` has a defined per-element valid/NULL result contract; this provider always creates one pipeline per call. `vkAllocateDescriptorSets` explicitly returns allNULL on failure. Fault tests preserve these exceptions instead of using illegal poison outputs for them.

This error-output correction covers this provider's own resources. Frozen635/644 lower initialization/legacy readback have a separately reported direct-output ownership gap. A successful lower open is the precondition of these component tests; injected lower creation/map failure recovery is not accepted by this receipt. Fixing that inherited lower path is separate work, and the normal real-GPU results do not establish all-driver-error rollback.

## Source/build boundary

The pure source tool consumes an exact641 manifest/source model and actual/canonical shader modules. It replays closed reflection, preserves complete modules and original draw bytes/indices, and generates immutable asset data under ignored build output. Original resources and generated SPIR-V are not committed to Git. The actual/canonical ASM/COFF/PE pair and native rendering receipt are separate checks.

The first native test must use a non-symmetric texture with varying source alpha and a distinct non255 destination alpha. It must check nearest-scaled RGB, row orientation and alpha preservation in the legal owned image, and separately submit/present the real swapchain draw. It must retain resource ownership across timeout/abort and verify initialization failure cleanup and close retry. This document does not claim those checks passed before their receipts exist.

Primary contracts: [viewport transform](https://docs.vulkan.org/refpages/latest/refpages/source/VkViewport.html), [RGB/alpha write masks](https://docs.vulkan.org/refpages/latest/refpages/source/VkPipelineColorBlendAttachmentState.html), and [image availability/visibility](https://docs.vulkan.org/refpages/latest/refpages/source/VkImageMemoryBarrier.html).

Output ownership contracts: [runtime error outputs](https://docs.vulkan.org/spec/latest/chapters/fundamentals.html), [host mapping success](https://docs.vulkan.org/refpages/latest/refpages/source/vkMapMemory.html), [pipeline partial creation](https://docs.vulkan.org/spec/latest/chapters/pipelines.html), and [descriptor allocation failure](https://docs.vulkan.org/refpages/latest/refpages/source/vkAllocateDescriptorSets.html).
