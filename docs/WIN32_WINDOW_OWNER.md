# ASM Win32 hidden window owner

`native/providers/win32_window_owner.asm.inc` supplies an independent native HWND
owner. Its implementation is x64 assembly calling Windows system APIs. It neither
loads GLFW nor uses C/C++ to implement the window lifecycle. This component is a
base for a future client window provider; it is not registered as Minecraft's
GLFW implementation and does not change the launcher's `full_game_ready` gate.

ABI1 creates only an initially hidden top-level window with fixed
`WS_OVERLAPPEDWINDOW` and `WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW`. `WS_VISIBLE` is
absent. There is no `ShowWindow`, focus operation, external-window enumeration,
input injection, HDC/WGL/OpenGL service or Java callback.

## Native ABI and ownership

All functions use Windows x64 calling convention and return a DWORD status in
EAX. Success is zero. Invalid arguments return 87, malformed initialized owner
data 13, a wrong OS thread 1444, invalid lifecycle state 5023, and active API or
callback reentry 170. OS failures return the Win32 error; a failing API that did
not set an error returns 31. Rejected guards do not partially change the owner.

| Export | Arguments |
| --- | --- |
| `boom_win32_window_owner_init` | RCX = zeroed, 8-byte-aligned Owner192 |
| `boom_win32_window_owner_open` | RCX = Owner192; RDX = immutable Config64 |
| `boom_win32_window_owner_pump` | RCX = Owner192; EDX = maximum 1..256 queued dispatches |
| `boom_win32_window_owner_post` | RCX = Owner192; RDX/R8 = native scalar wParam/lParam for its `WM_APP+1` |
| `boom_win32_window_owner_close` | RCX = Owner192 |
| `boom_win32_window_proc` | Windows WNDPROC ABI; called by Windows only |

`init` fixes the current OS thread as owner. Creation, pumping, posting and
closing must occur on that same live thread. A different thread must marshal a
request to that thread rather than call these functions. Close each owner before
its thread exits. There is no thread migration, shared owner mutation or global
window registry. Independent owners may run on independent threads.

Owner storage has a fixed address until successful close. The caller must keep
the provider module loaded until every associated HWND and registered class has
been retired. `GetModuleHandleExW(FROM_ADDRESS | UNCHANGED_REFCOUNT)` identifies
the module containing the ASM WNDPROC; it does not acquire an unload lease. The
caller supplies readable bounded native buffers and must not free, change or
overlap them with Owner192 during `open`. These are native memory contracts,
not Java object references or GC roots.

| Owner192 offset | Field |
| --- | --- |
| 0/4/8 | DWORD magic `0x4f574e57`, ABI 1, bytes 192 |
| 12/16/20/24/28 | DWORD state, OSID, active API, class atom, last error |
| 32/40 | QWORD HWND, module HINSTANCE |
| 48/52/56/60 | DWORD creation error, cleanup error, close requested, quit observed |
| 64/72/80 | QWORD `WM_NCCREATE`, `WM_NCDESTROY`, successful `DestroyWindow` counts |
| 88/96/104/112 | QWORD message count, user-message count, last wParam/lParam |
| 120/124 | DWORD last message, last pump's explicit dispatch count |
| 128/136 | QWORD self identity; DWORD active WNDPROC depth |
| 140..191 | Zero reserved storage |

Config64 contains DWORD magic `0x46435757`, ABI 1, bytes 64 and zero at 12;
QWORD class-name UTF-16 pointer at 16; DWORD name units/width at 24/28; QWORD
title UTF-16 pointer at 32; DWORD title units/height at 40/44; zero QWORDs at
48/56. Class names have 1..255 UTF-16 units, titles 0..255, and both require an
in-range trailing NUL with no embedded NUL. Each dimension is 1..4096. The
strings are needed only until `open` returns; cleanup uses the returned class
atom and module rather than retaining a string pointer.

## Lifecycle and message semantics

States are EMPTY=0, OPENING=1, READY=2, CLOSING=3, CLOSED=4 and CLEANUP_RETRY=5.
Each owner registers its own class. An existing class name is rejected rather
than adopted. During synchronous `WM_NCCREATE`, the ASM WNDPROC binds the owner
through `GWLP_USERDATA`; `open` checks that the returned HWND is that same handle.
`WM_NCDESTROY` detaches userdata and clears the native HWND. `WM_CLOSE` sets a
request flag; the explicit close function performs destruction. This component
does not post `WM_QUIT` when a window is closed.

Creation failure rolls back any acquired HWND and class. Cleanup first calls
`DestroyWindow`, then `UnregisterClassW`. A failure retains the remaining real
resource and CLEANUP_RETRY state; a later same-thread close retries it. A failed
destroy keeps both HWND and class. A failed unregister keeps only the class.
Successful CLOSED is terminal and repeat close is byte-idempotent. A separate
new Owner192 is required for a new lifecycle.

The pump selects queued messages for its own HWND. It has no child-window API and
does not consume another owner's posted messages or unrelated thread messages.
It first peeks without removal, so an observed `WM_QUIT` remains queued. If quit
arrives between the two peeks and is removed by Windows' special quit handling,
the same exit code is posted back. No keyboard translation or input interface is
implemented in this version.

Windows may synchronously dispatch **nonqueued sent messages for other windows
on the calling thread** during `PeekMessageW`. The pump limit bounds explicit
queued dispatches, not the total callback count or wall-clock duration. It is not
an isolation boundary for an arbitrary shared UI thread. The initial native
tests run on owned worker threads and create only their own hidden HWNDs.

## Build and verification

The source/build tool accepts explicit ML64, LINK and SDK library paths, requires
a fresh output beneath this project's `.boom` or `dist`, records source/tool
identity before and after, and compares complete normalized COFF including unwind
and relocation targets plus the complete paired DLL bytes. It checks the exact
exports/imports and rejects mutable module globals.

```powershell
D:\Dev\Python312\python.exe scripts/win32-window-owner-source.py --output .boom/window-owner-example/machine
D:\Dev\Python312\python.exe tests/win32_window_owner_native.py --candidate .boom/window-owner-example/machine/candidate.json --output .boom/window-owner-example/native
```

The first implementation was verified in `.boom/win32-window-owner-v631-a`:
13 groups, 134 native API requests, real hidden HWND lifecycle and WNDPROC,
bounded queued dispatch, two-owner and thread-message isolation, preserved quit
code, same-name class collision, unchanged wrong-thread/busy/invalid-input
rejection, repeat close, and four OS threads with 32 posted scalar messages.
Create/destroy/unregister failure cases link the **unchanged production object**
with small test-only ASM WinAPI failure seams. Real registration, destruction and
unregistration verify rollback and retained-resource retry; the seams do not
count as additional production implementations.

No existing desktop window, account, real input or original game execution was
used. Java callback/root ownership, GLFW ABI compatibility, cursor/monitor/input
services, WGL/GL capabilities, rendering and the original client window remain
separate work. No GC compatibility is claimed for this native-only record.

## Microsoft contracts checked

- [CreateWindowExW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-createwindowexw): parameters, class atom and synchronous creation messages.
- [WM_NCCREATE](https://learn.microsoft.com/en-us/windows/win32/winmsg/wm-nccreate): CREATESTRUCT argument and failure return.
- [SetWindowLongPtrW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwindowlongptrw): distinguish successful previous-zero userdata from failure with cleared last error.
- [DestroyWindow](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-destroywindow): destruction belongs to the creating thread.
- [RegisterClassExW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-registerclassexw) and [UnregisterClassW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-unregisterclassw): class atom lifetime, no remaining windows, explicit DLL class cleanup.
- [PeekMessageW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-peekmessagew): HWND queue filter, nonqueued dispatch and special quit handling.
- [GetModuleHandleExW](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-getmodulehandleexw): module-address lookup without a retained reference.
- [Window styles](https://learn.microsoft.com/en-us/windows/win32/winmsg/window-styles) and [extended styles](https://learn.microsoft.com/en-us/windows/win32/winmsg/extended-window-styles): no initial visibility or activation.
