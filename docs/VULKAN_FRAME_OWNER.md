# Versioned Vulkan frame ownership

This new assembly lower separates an owned Vulkan device/window from renderer children and recording frames. It is a component boundary, not an installed original-client renderer. The original blit shader build is separate; no original Java draw or game first-frame acceptance follows from native render-pass tests.

The frozen Vulkan635 and gateway638 sources remain unchanged. A new source tool composes635's full source with a private namespace and an exact inverse. Four logical changes are explicit: the base Owner version, all required surface usage bits, the selected format's color-attachment feature and swapchain color-attachment usage/publication. An ABI1 transfer-only owner is rejected, not upgraded silently.

## Objects and explicit compatibility

The new Base4096 has ABI2 and the previous private offset layout. Its actual swapchain usage is `TRANSFER_DST | COLOR_ATTACHMENT` (`0x12`); the physical format must advertise optimal color attachments. Two private link cells at2432/2440 identify an attached Sidecar/session. The actual usage/features are recorded at2448/2452. Callers do not modify these cells.

The fixed-address Sidecar2048 is a separate caller-owned block. It never occupies gateway638's reserved space. Its header has magic `VRF2`, ABI2, bytes2048, self48, base56, creating OS thread16, per-call active20 and native dispatch depth168. Sixteen generation-tagged renderer-child records start at1024. A canonical current FrameLease128 starts at256. Sidecar generations never reset on detach/reopen; tokens are context-scoped `(Sidecar,token)` native handles, not global JVM IDs or managed references.

The source builder normally exposes versioned `boom_vulkan_frame_base_*` and `boom_vulkan_frame_owner_*` exports. `--legacy-signatures` explicitly adds six thin old-signature names routed to the versioned base factory. Such a unit must not be linked together with635's Vulkan object. The original Win32 object is reused. Prior635/638 verification remains historical and does not certify this new combination.

Gateway638's existing `cw_poll` directly pumps/drains native events and its window/ready checks compare the same HWND; these do not call635's `vkr_enter`. The explicit old-signature Vulkan pump shim follows the new base's sidecar link while attached. It rejects active frames/reentry and pumps the same Win32 owner without holding the per-call GPU guard over USER32 dispatch. Dispatch depth prevents mutation while read-only status remains available. The base active cell is an ownership reservation whose competing entry fails busy; nobody waits on it.

The638 subclass still only queues native scalars on a USER32 stack. Java callbacks remain outside that stack. A future source adapter must not drain Java callbacks during a recording frame lease. Real game callback/source adapters remain uninstalled.

The pump accepts the idle attached state. A recording-frame state returns `ERROR_INVALID_STATE` (5023); recursive USER32 dispatch or an active competing call returns `ERROR_BUSY` (170). Both paths preserve the frame and reject dispatch.

## Public control ABI

All control calls return DWORD status. The owner, output structures and base require eight-byte alignment and live native memory. Outputs must have their exact size and must not overlap either complete owner. This is a typed native contract, not an arbitrary-pointer sandbox.

| Export suffix after `boom_vulkan_frame_owner_` | Win64 inputs |
|---|---|
| `init` | `RCX=zero Sidecar2048`, `RDX=initialized ABI2 Base4096` |
| `attach` | `RCX=Sidecar`; validate open base and reserve exclusive ownership |
| `child_acquire` | `RCX=Sidecar`, `RDX=DeviceSnapshot768`, `R8D=768` |
| `child_release` | `RCX=Sidecar`, `RDX=child token` |
| `begin` | `RCX=Sidecar`, `RDX=child token`, `R8=FrameLease128`, `R9D=128` |
| `end` | `RCX=Sidecar`, `RDX=frame token`; retries resume the recorded phase |
| `abort` | `RCX=Sidecar`, `RDX=child token`; also settles a failed begin with no published frame output |
| `close` | `RCX=Sidecar`; detach only after children/frames are settled |
| `status` | `RCX=Sidecar`, `RDX=Status128`, `R8D=128`; read-only, including USER32 reentry |
| `pump` | `RCX=Sidecar`, `EDX=limit1..256`; no active frame |

DeviceSnapshot768 contains the owner/session/child identity, instance/physical-device/device handles, admitted loader access, queue family, actual format/colorspace/extent/API/device type and an actual520-byte memory-properties copy. It provides no pointer into the private base. Its validity ends when the child is released or its device/session is retired.

| DeviceSnapshot768 offset | Value |
|---|---|
| D0/D4/D8/D12 | `0x32444B56`,2,768,0 |
| Q16/Q24 | exact Sidecar, child token |
| Q32/Q40/Q48 | instance, physical device, device |
| Q56/Q64 | device/instance `GetProcAddr` |
| D72/D76/D80 | queue family, format, colorspace |
| D84/D88/D92/D96/D100 | width, height, API version, device type, maintenance1 enabled |
| Q104/Q112/Q120 | session, base generation,0 |
| 128..647 | copied `VkPhysicalDeviceMemoryProperties`520 bytes |
| 648..767 | zero |

FrameLease128 contains sidecar/frame/child identity, command buffer, acquired image/index/format/extent, session/device and the required COLOR_ATTACHMENT initial/final child layout. The child records only through this lease; it may not end/reset/submit the command buffer or present the queue. End/abort trust only the canonical stored token/state, not modified copies of public frame fields. The child must finish its render pass and restore COLOR_ATTACHMENT layout before end.

| FrameLease128 offset | Value |
|---|---|
| D0/D4/D8/D12 | `0x32464B56`,2,128,1 |
| Q16/Q24/Q32 | exact Sidecar, frame token, child token |
| Q40/Q48 | recording command buffer, acquired image |
| D56/D60/D64/D68 | image index, format, width, height |
| D72/D76 | required initial/final `COLOR_ATTACHMENT_OPTIMAL`2 |
| Q80/Q88 | session, device |
| 96..127 | zero |

Status128 includes state, last operation/stage, actual `VkResult`, retained first error, cleanup error, device-lost flag, children, frame phase, acquired index and both semaphore states. It reports real HWND/session/counters. Its flags distinguish an active call, OS dispatch, attached-device/window readiness and an outstanding frame lease. They are not GLCapabilities or game readiness.

Its header is `D0=0x32514B56,D4=2,D8=128`. DWORDs12..60 are state, status, stage, `VkResult`, first error, cleanup error, lost, children, phase, image index, needs-base-close, acquire-signal state and render-signal state. QWORDs64..112 are session, current child, current frame, completed present-resource count, actually released abort count, HWND and base generation. D120 is abort outcome; D124 flags are active1, USER32 dispatch2, native device/window ready4 and outstanding frame8.

The lower is synchronous at each successful end, so a renderer can retire per-frame objects once end succeeds. On timeout/error it must retain every referenced resource until the matching end/abort settles the tracked work. A live child keeps the device alive, including its images, buffers, framebuffers and future pipelines; their destruction belongs to that child before release.

## Submission, abort and lifetime

Attachment reserves the base until detach; competing legacy clear/present/close returns busy. Children keep the device alive. Lower close refuses live children or a frame/GPU obligation; it does not destroy the HWND. After renderer resources are destroyed and the lower detaches,638 can remove its subclass and invoke the actual base close.

Begin resets an unused acquire fence, acquires an actual image and waits the acquire fence. It validates safe per-image reuse, resets/begins the command buffer and records the transition to COLOR_ATTACHMENT. Failed output is unchanged. End records the final dependency to PRESENT, ends the command buffer, submits with an ALL_COMMANDS acquire-semaphore wait and signals the image-specific render semaphore. A separate command-ended phase prevents repeated command end after a reset/submit failure. Pending flags are published only after a submit succeeds.

Submission completion and presentation completion are distinct. End waits the submit fence, presents with an enabled maintenance1 present fence and waits resource-release completion. A submit fence or queue/device idle is never used as presentation proof. Counters do not claim an image was displayed.

Before presentation, abort consumes a signaled acquire or render semaphore using an empty submit/fence. Persistent drain phases prevent duplicate waits/submits on retry. Only after all device uses complete does it call the actually enabled `vkReleaseSwapchainImagesEXT`; release alone neither consumes those semaphores nor changes image contents/layout. No clearing-present substitutes for cancellation.

An already-enqueued successful present cannot be cancelled. Abort may settle its fence and report outcome2, a real completed present-resource event, rather than increasing the abort counter. Actual released pre-present images report outcome1. Retired WSI errors report outcome3 and require base close; lost devices report outcome4. The first failure remains separate from successful cleanup.

Present OOM (`-1/-2`) was not enqueued and leaves an unsignaled present fence outside the pending set. Other enqueued presentation errors retain their fence obligation and retire the WSI image for destruction rather than releasing an already-presented image. Timeouts retain exact phase/ownership. Device lost publishes no successful frame; destruction follows the lost-device rules after children relinquish their resources. Reopen creates a new device/session and old handles cannot regain validity.

Successful attachment snapshots the current base's device-loss classification. Reopening a device and reattaching the same Sidecar therefore cannot report a prior session's lost bit alongside a healthy current device. Failed attachment does not clear that classification. The separate first/cleanup error fields retain their lifetime history.

Runtime build, native validation and actual original shader drawing are separate receipt scopes. The initial native renderer fixture clears the real swapchain render pass and presents it. A separate fixture-owned color-attachment/transfer-source image is cleared and read back through the public device/frame capability. The swapchain keeps usage `0x12` and is never used as a transfer source. The separate image's pixels do not establish the displayed image's pixels. This is a controlled lower-API test, not a replacement original program or client frame.

## Build and validation

Build a fresh ignored candidate with the frozen635 candidate/proof as explicit inputs:

```text
python scripts/vulkan-frame-owner-source.py --output .boom/frame-build \
  --base-candidate <635-candidate.json> --base-verification <635-verification.json> \
  --legacy-signatures
python tests/vulkan_frame_owner_source.py
python tests/vulkan_frame_owner_native.py --candidate <frame-candidate.json> \
  --verification <frame-verification.json> --output .boom/frame-native
```

The native runner assembles only its controlled renderer/delegates. It reuses the exact production actual/canonical pair. `--reuse-fixture` accepts an already-verified helper pair with the same production object and unchanged helper source. `--validate-inputs-only` hashes production inputs and, when `--fixture`/`--gateway-proof` are provided, checks their direct production identity too. Outputs must be fresh directories inside this project's ignored `.boom` or `dist`.

The optional638 integration takes the complete explicit set `--gateway-candidate`, `--gateway-verification`, `--gateway-fixture` and `--runtime-import-lib`. It reuses638's unchanged helper/metadata objects and real ASM heap. This limited slice creates no callback objects or Java calls; its controlled mask24 is unused. It verifies ready, geometry and native poll on the same hidden HWND, frame-time pump rejection, preservation when attached close fails and successful close retry after detach. The unchanged638 facade maps the underlying busy close to its existing status31.

The initial validation records12 pure source tests and13 native groups/351 requests. It includes real render-pass clear/present, four separate-image pixels, child capacity/generations, a native USER32 reentry, not-enqueued OOM, distinct submit/present wait timeouts, semaphore drains before release, WSI retirement and actual close/open of the device with the same Sidecar. Device-loss injection happens only after a real successful submit-fence wait and before presentation; the driver remains healthy and no actual submitted work is destroyed while in use. Physical driver loss was not induced. The source tool and whole COFF/PE equality are separate from this native evidence.

The original641 `blit_screen` shader build has not yet been used to create a graphics pipeline or draw through this API. No original Java renderer, automatic launcher adapter or full-client frame is accepted here.

Primary contracts: [swapchain image release](https://docs.vulkan.org/refpages/latest/refpages/source/vkReleaseSwapchainImagesEXT.html), [queue present](https://docs.vulkan.org/refpages/latest/refpages/source/vkQueuePresentKHR.html), [present-resource fence](https://docs.vulkan.org/refpages/latest/refpages/source/VkSwapchainPresentFenceInfoKHR.html), and [semaphore reuse](https://docs.vulkan.org/guide/latest/swapchain_semaphore_reuse.html).
