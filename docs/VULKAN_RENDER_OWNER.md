# Native Vulkan render owner

This component supplies a Vulkan 1.2 GPU foundation in x64 assembly. It creates its own hidden Win32 window, instance, physical/logical device, graphics/present queue, Win32 surface, swapchain, transfer image and coherent readback buffer. The original client renderer, Java callbacks, GLFW ABI, shader pipelines and original OpenGL-call adaptation remain separate work. This component does not set `full_game_ready`.

The runtime links only the unchanged assembly Win32 owner and this Vulkan assembly unit, with Windows system imports. It loads `System32/vulkan-1.dll` using `LoadLibraryExW(LOAD_LIBRARY_SEARCH_SYSTEM32)` and obtains the Vulkan dispatch through `vkGetInstanceProcAddr`/`vkGetDeviceProcAddr`. The system Vulkan loader and GPU driver are required. No GLFW C DLL, OpenGL/WGL fallback, Vulkan SDK library, C/C++ renderer or JVM renderer is used. Python is confined to builds and tests.

The initial device domain requires an integrated or discrete GPU, Vulkan 1.2, a graphics queue supporting the actual Win32 surface, RGBA8 optimal transfer support, device-local image memory and host-visible/coherent readback memory. CPU/software devices are rejected. Required instance extensions are `VK_KHR_surface`, `VK_KHR_win32_surface`, `VK_KHR_get_surface_capabilities2` and `VK_EXT_surface_maintenance1`; required device extensions are `VK_KHR_swapchain` and `VK_EXT_swapchain_maintenance1`. The `swapchainMaintenance1` feature is queried and explicitly enabled at device creation. Unsupported inputs fail instead of falling back to a legacy graphics API.

## ABI and ownership

Six exports return a DWORD status:

| Export suffix after `boom_vulkan_render_owner_` | Win64 arguments |
|---|---|
| `init` | `RCX = Owner4096*` |
| `open` | `RCX = Owner4096*`, `RDX = Config64*` |
| `clear_read` | `RCX = Owner4096*`, `EDX = packed RGBA8`, `R8 = Pixel32*` |
| `present` | `RCX = Owner4096*`, `EDX = packed RGBA8` |
| `pump` | `RCX = Owner4096*`, `EDX = bounded message limit` |
| `close` | `RCX = Owner4096*` |

The eight-byte-aligned Owner4096 starts entirely zero, is initialized once, remains at a fixed address and belongs to the initializing OS thread. The owner is opaque: callers must not change its native handles, dispatch pointers or the embedded Win32 owner. All operations reject a different thread, a copied owner or reentry. Its embedded Win32 owner at byte 1920 is controlled exclusively by this layer; callers must never close that HWND through the lower API while Vulkan owns it. Successful close permits reopening the outer owner, which reinitializes the fully released inner owner. Separate owners on separate OS threads have independent HWND/device/resource state.

| Owner offset | Value |
|---:|---|
| 0/4/8 | magic `0x4f524b56`, ABI 1, bytes 4096 |
| 12/16/20 | state, OS thread, active call |
| 24/28/32 | status, creation stage, signed last failing `VkResult` |
| 36/40/44 | original creation error, cleanup error, device-lost flag |
| 48/56/64/72 | self, loader module, process heap, owned 262144-byte workspace |
| 80/88/96/104 | instance, physical device, device, queue |
| 112/120/128/136 | surface, swapchain, command pool, command buffer |
| 144/152/160/168 | transfer image/image memory, readback buffer/buffer memory |
| 176/184/192/200 | mapped pointer, submit fence, acquire fence, acquire semaphore |
| 208 | reserved zero; no single shared render-finished semaphore |
| 216/220/224/228 | queue family, image/buffer memory types, maintenance feature enabled |
| 232/236/240/244/248 | surface width/height/format/colorspace/image count |
| 252/256/260 | offscreen layout, pending bits, acquired image index |
| 264/272/280 | completed readbacks, completed present-resource fences, successful opens |
| 288/292/296/300 | actual API, vendor/device IDs, physical-device type |
| 304/560 | 256-byte device name, original 520-byte memory properties |
| 1080/1208 | at most 16 swapchain image handles/layouts |
| 1280 | 80 native dispatch pointer cells; unused cells stay zero |
| 1920 | unchanged Win32 Owner192 |
| 2112/2240/2368 | 16 render-finished semaphores, 16 present fences, 16 pending DWORDs |
| 2432–4095 | reserved zero |

States are empty 0, opening 1, ready 2, closing 3, closed 4 and cleanup-retry 5. Pending bits are submitted work 1, acquire-fence wait 2, queued present 4 and outstanding acquired image 8. Pending work blocks further recording. The caller retains the owner and its DLL until successful cleanup; a timeout does not grant permission to discard either.

Config64 is eight-byte aligned, with DWORD magic `0x46434b56`, ABI 1, bytes 64 and reserved zero at 12. QWORD 16 points to the unchanged Win32 Config64. DWORDs 24–40 are API `0x402000`, readback width 2, height 2, WSI enabled 1 and hardware mask 6; bytes 44–63 are zero. The window config and its bounded UTF-16 name/title spans must be disjoint from the entire owner, as must Config64 itself. The inner window begins hidden and this component never calls `ShowWindow`.

Pixel32 contains four actual RGBA8 pixels at offsets 0, 4, 8, 12, followed by DWORD format 37 (`R8G8B8A8_UNORM`), width 2, height 2 and zero. It is written only after GPU submission completes, the transfer-to-host dependency is satisfied and coherent memory has been read and unmapped. Failure leaves the output unchanged. Output overlapping Owner4096 or lacking eight-byte alignment is rejected.

Statuses are success 0, data 13, OS/Vulkan error 31, unsupported 50, arguments 87, busy 170, wrong thread 1444, timeout 1460 and state 5023. An unsupported device or fixed format domain is explicit; the component does not silently substitute a CPU renderer. Finite fence waits use five seconds; the native test parent additionally imposes a 90-second process deadline. Vulkan device-idle and individual Windows/driver calls do not expose this fence timeout.

## GPU synchronization and rollback

Offscreen clear uses an optimal 2×2 image and a 16-byte buffer. Image barriers transition undefined/transfer-source to transfer-destination, then transfer-source after clearing. Copy-to-buffer is followed by a transfer-write to host-read buffer barrier. The selected readback memory is host coherent, so no unsupported noncoherent-memory path is implied.

Present uses one render-finished binary semaphore per swapchain image. Reacquiring an image and waiting its acquire fence establishes safe image/semaphore reuse. Each present additionally supplies a `VkSwapchainPresentFenceInfoEXT` fence, which is waited before the call reports completion and before close releases presentation resources. Such a fence proves resource-release safety; it does not prove that a frame appeared on a monitor. Neither a submit fence nor `vkDeviceWaitIdle`/`vkQueueWaitIdle` is treated as presentation completion. These requirements follow the [Khronos semaphore-reuse guide](https://docs.vulkan.org/guide/latest/swapchain_semaphore_reuse.html) and [present-fence contract](https://docs.vulkan.org/refpages/latest/refpages/source/VkSwapchainPresentFenceInfoKHR.html).

`VK_ERROR_OUT_OF_HOST_MEMORY` and `VK_ERROR_OUT_OF_DEVICE_MEMORY` from `vkQueuePresentKHR` mean that the present was not enqueued. Their unsignaled present fence is removed from the pending set; the acquired-image bit remains set, preventing new work until close. Errors such as out-of-date or surface-lost retain the queued completion obligation. This distinction follows the [queue-present failure contract](https://docs.vulkan.org/refpages/latest/refpages/source/vkQueuePresentKHR.html). Swapchain resize/recreation is outside this initial component.

Cleanup first waits any pending acquire fence and all pending present fences, then waits device work. It unmaps, releases synchronization objects, command pool, swapchain, buffer/memory, image/memory, device, surface, instance, loader/workspace and finally the HWND/class. Handles remain owned if a wait/release fails; state 5 permits retry. If Vulkan reports device lost, the flag and original result remain recorded, output is never published and destruction follows Vulkan's lost-device rules rather than waiting for recovery. The tests simulate that result after a real completed submit; they do not claim to have caused physical GPU loss.

## Build and verification

The formal builder preserves the full ASM fragment and unchanged Win32 source, assembles actual/canonical objects, compares complete normalized COFF including relocations/unwind and compares the complete linked PE. It accepts only fresh project `.boom` or `dist` outputs. All input files are hashed before and after. No C ABI reference object is a runtime link input: development layout checks used data-only `sizeof`/`offsetof` records from pinned official Khronos Vulkan headers. [Loader dispatch rules](https://docs.vulkan.org/guide/latest/loader.html) and [feature query/enable rules](https://docs.vulkan.org/refpages/latest/refpages/source/VkPhysicalDeviceSwapchainMaintenance1FeaturesKHR.html) remain authoritative.

```powershell
D:/Dev/Python312/python.exe scripts/vulkan-render-owner-source.py --output .boom/vulkan-owner/build-a
D:/Dev/Python312/python.exe tests/vulkan_render_owner_source.py
D:/Dev/Python312/python.exe tests/vulkan_render_owner_native.py --candidate .boom/vulkan-owner/build-a/candidate.json --verification .boom/vulkan-owner/build-a/verification.json --output .boom/vulkan-owner/native-a
```

The native suite opens only its own hidden HWNDs. It checks real GPU clear/readback, repeated swapchain present with maintenance fences, same-thread/fixed-address guards, reopen, two independent OS threads, partial-creation rollback and pending-work cleanup. Test-only assembly delegates inject a timeout, un-enqueued present OOM or lost result. One separate partial-open fixture replaces exactly the original `vkBindImageMemory` call after real allocation; its remaining source is inverted back to the original and checked. These delegates are not delivered in the runtime and do not stand in for GPU success. The receipts separate production code, controlled failure scope and actual hardware operations. No original game window, original render loop, Java GC or callback integration is accepted by these tests.
