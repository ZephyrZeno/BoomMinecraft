# ASM WGL core context owner

Status as of 2026-11-30: development reference only. The user's delivery target
is now the [assembly Vulkan renderer](VULKAN_RENDERER.md). This component's
historical native results remain valid for its own WGL contract; it must not be
linked into the delivered game graph or counted as Vulkan/client acceptance.

`native/providers/wgl_context_owner.asm.inc` owns one initially hidden Win32
window, a retained client HDC, and an OpenGL core rendering context. It links
the unchanged `win32_window_owner.asm.inc`. Its runtime is assembly plus
Windows and the installed OpenGL driver. There is no GLFW implementation,
Java bridge, Java GC integration, shader/texture renderer, or original game
presentation. `full_game_ready` remains false.

The locked Minecraft 1.21.1 client Window (`fam`, source Class SHA256
`08d22580b99e9e1e4a45e05c3b02702174dd72252f5a2515480a6fd4517f4ff3`)
requests OpenGL 3.2, the core profile, and forward compatibility. The source
tool checks the original Class identity and derives those four constant
GLFW hints. It does not execute that Java code. The development receipt
also joins the official version metadata, client JAR, and official mappings.

The WGL request uses major/minor 3.2, core profile bit 1 and WGL forward bit
2. After binding the final context the owner queries the actual GL version,
profile and GL forward bit 1. A later compatible core version is acceptable.
The temporary legacy context only resolves the required ARB extension
functions. It is unbound and deleted before the final context is admitted.
Missing extensions, an unsupported version, or a wrong profile fail; the
bootstrap context is never reported as a successful target context.
These attributes and their queried meanings follow the
[Khronos ARB context specification](https://registry.khronos.org/OpenGL/extensions/ARB/WGL_ARB_create_context.txt).

## Native ABI

Callers allocate a zeroed, 8-byte-aligned, fixed-address `Owner512`. Its
embedded `Win32 Owner192` starts at byte 320 and is private to the WGL layer.
Callers must not mutate the owner or invoke the embedded Win32 owner's API.
Each owner is confined to its initializing OS thread, including close.
The owner storage and provider DLL must remain alive until close succeeds,
including while cleanup is retryable; the HWND callback resides in that DLL.

| Export | Native arguments | Result |
| --- | --- | --- |
| `boom_wgl_context_owner_init` | owner | status DWORD |
| `boom_wgl_context_owner_open` | owner, Config96 pointer | status DWORD |
| `boom_wgl_context_owner_clear_read` | owner, RGBA8888 DWORD, Pixel8 pointer | status DWORD |
| `boom_wgl_context_owner_swap` | owner | status DWORD |
| `boom_wgl_context_owner_pump` | owner, message limit | status DWORD |
| `boom_wgl_context_owner_close` | owner | status DWORD |

Owner header: magic `0x4f4c4757`, ABI 1, bytes 512. Its important offsets are
state 12, thread ID 16, active 20, last error/stage 24/28, creation and cleanup
errors 32/36, self 48, HDC 56, bootstrap HGLRC 64, core HGLRC 72, actual
version/profile/flags 88..100, requested attributes 104..116, creation and
cleanup stages 120/124, HWND 128, GL strings 136..152, counters 160/168, and
the embedded Win32 owner 320. Driver string pointers are only valid while
the context is open; close clears them. The complete offsets are available
as `ABI` in `scripts/wgl-context-owner-source.py`.

`Config96` contains magic `0x46434757`, ABI 1, bytes 96, zero DWORD at 12,
Win32 Config64 pointer at 16, requested major/minor/profile/flags DWORDs at
24..36, and color/alpha/depth/stencil DWORDs at 40..52. Bytes 56..95 are zero.
The original Win32 configuration and its strings must remain valid for
`open`; no configuration or string may overlap the enclosing Owner512.
The native request permits major 3..9/minor 0..9 with a minimum of 3.2,
core profile 1, forward bit 2, and optional debug bit 1. Unsupported requests
are rejected by the real driver. The current pixel policy is RGBA,
24 color bits, 8 alpha, 24 depth, 8 stencil, and double buffering.

The pixel format is selected and described before it is set, exactly once
for each fresh HWND. Required flags and channel sizes are checked. Generic
GDI formats, stereo, and palette formats are rejected. No software or legacy
fallback is attempted. This is an installed-driver contract; native receipts
record the actual vendor/renderer and the PFD flags. See Microsoft's
[pixel format description](https://learn.microsoft.com/en-us/windows/win32/api/wingdi/ns-wingdi-pixelformatdescriptor)
and [one-time SetPixelFormat rule](https://learn.microsoft.com/en-us/windows/win32/api/wingdi/nf-wingdi-setpixelformat).

The unchanged Win32 class uses a common DC. The WGL layer adds the two
OpenGL clipping styles before `GetDC` and retains that same HDC until
same-thread `ReleaseDC`. It never asks for a screen DC. This follows the
[GetDC common-DC lifetime contract](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getdc).

`Pixel8` is an aligned eight-byte output: low DWORD is RGBA8888 with R in
the least significant byte; the second DWORD is zero. It is written only
after successful readback and cannot overlap Owner512. Clear/readback
requires the default read/draw framebuffer and no pixel-pack buffer.
It resets row/skip packing, sets RGBA color masks and reads one pixel from
the back buffer. This private component controls its GL state; it does not
promise to preserve a future renderer's pipeline state.

## Lifecycle and failure behavior

States are empty 0, opening 1, ready 2, closing 3, closed 4, and cleanup-retry
5. Status values include success 0, malformed data 13, unsupported 50,
arguments 87, missing procedure 127, busy 170, wrong thread 1444 and state
5023. OS failures preserve `GetLastError`, using 31 if it is zero. Separate
creation and cleanup fields retain the original failure and any rollback
failure.

`open` rejects an existing current context/DC. After synchronous OS calls,
each transition checks the expected current pair again before binding or
unbinding. Ready operations check both final HGLRC and HDC. The owner never
steals or unbinds a foreign current context. WGL context/DC association and
thread confinement follow
[wglMakeCurrent](https://learn.microsoft.com/en-us/windows/win32/api/wingdi/nf-wingdi-wglmakecurrent).

Cleanup unbinds only its own current context, deletes core and bootstrap
contexts, releases the HDC, and finally delegates HWND destruction and
class removal to the original Win32 owner. Any failed release retains that
handle and all dependent resources in state 5 for retry. `close` is
idempotent after success. A closed owner may reopen by creating a new HWND
and setting that new window's pixel format once. None of the APIs calls
`ShowWindow` or sends desktop input.

## Development checks

Build with `scripts/wgl-context-owner-source.py`, supplying an original
Window Class, its exact name and SHA256, and a fresh `.boom` or `dist`
output. The tool produces paired actual/canonical Win32 and WGL COFF
objects and identical linked DLLs using the installed MSVC/Windows SDK.
No game runtime or Code0 body is generated by this tool.

`tests/wgl_context_owner_source.py` tests original hint evidence and source
identity/ABI boundaries with a small Classfile fixture.
`tests/wgl_context_owner_native.py` requires explicit production candidate
and verification artifacts. It tests real hidden-window context creation,
version/profile/flags, RGBA pixels, swaps, thread/fixed-address guards,
foreign current preservation, real unsupported-version rollback and reopen,
and cleanup retry after ASM-injected delete/release failures. The failure
fixture relinks the unchanged production objects and uses real OS delegates;
it does not provide the positive GL implementation.

The native runner uses only its own initially hidden HWNDs. It records
actual renderer/version and resource closure. Those results establish this
component's contract and do not establish Minecraft rendering, GLFW ABI,
Java GC safety, full client startup, or game acceptance.
