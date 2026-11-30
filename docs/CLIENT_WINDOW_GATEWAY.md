# Source-bound client window gateway component

This is an assembly component for the Vulkan client path. It uses the **same HWND and surface** inside the unchanged Vulkan635 owner. It adds a native subclass/event queue and an explicit Java-callback root bank. It is not an installed GLFW replacement or a completed Java callback provider.

The production game-callback mask is currently **zero**. No actual selected AOT `invokeinterface` thunk has been admitted here. A declaration, a diagnostic stub, a caller-provided `verified` boolean or a controlled test callback cannot enable that mask. Production bindings remain rejected by the source API. Native verification uses two explicitly controlled typed callbacks matching the real WindowSize/FramebufferSize signatures; it does not count as original callback execution.

## Existing limits and the new boundary

The frozen Win32 Config64 has no callback field. Its reserved fields must be zero. The original Owner192 and `GWLP_USERDATA` must remain exact; its window procedure handles creation/destruction, a close request and a diagnostic user message. The original pump does not translate keyboard messages. Adding callback pointers to its reserved cells or replacing its user-data pointer would violate its ABI.

The gateway uses Windows `SetWindowSubclass` with a native reference to the gateway and calls `DefSubclassProc`, preserving the original chain and user data. It installs/removes the hook on the owning OS thread, as required by [Microsoft's subclass contract](https://learn.microsoft.com/en-us/windows/win32/api/commctrl/nf-commctrl-setwindowsubclass). No Java call, GC call or root lock occurs on a USER32 window-procedure stack. The new gateway pump runs `TranslateMessage`/`DispatchMessage` and then drains typed native records before removing the next message. [TranslateMessage](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-translatemessage) is a separate platform operation, not a capability of the old owner.

The implemented OS notification kinds are WindowPos, WindowSize, FramebufferSize and WindowFocus, bitmap `0x3c`. Initial geometry equivalence is confined to a real window DPI of 96; another DPI explicitly fails creation. Keyboard/text, cursor, scroll, drop and monitor decoders remain unsupported. A kind requires both its OS decoder and an admitted typed dispatcher. Missing support returns an error before changing the old registration or roots.

## Native ABI

The component owns one static fixed-address `Owner65536`, one UI OS thread and one HWND. It embeds the unchanged Vulkan Owner4096 at byte 4096. The latter's Win32 Owner192 remains at gateway byte 6016 and its HWND at byte 6048. Gateway HWND88 must equal that actual HWND. There is no second create-window call.

| Export | Win64 arguments/result |
|---|---|
| `boom_client_window_gateway_init` | `RCX=exact Owner65536`, `RDX=exact Pool192`; DWORD status |
| `boom_client_window_gateway_call` | `RCX=Context32`, `RDX=native QWORD argv`, `R8=exact Site64`, `R9=exact Pool192`; raw RAX, operation status at Owner128 |
| `boom_client_window_gateway_roots_begin` | `RCX=Pool192`, `RDX=disjoint writable Span16`; DWORD status, obtains shared root lease |
| `boom_client_window_gateway_roots_end` | `RCX=Pool192`; DWORD status, matching OS thread releases lease |
| `boom_client_window_subclass` | standard six-argument Windows `SUBCLASSPROC`; never directly calls Java |

The owner state is initialized 1, opening 2, window-ready 3, window-closed 4, cleanup-retry 5 or terminated 6. A zero owner is required before init. Copying the owner, changing its heap lifetime or calling UI operations from another OS thread is invalid. Heap magic/ABI1, RTYP ABI1/2 with the existing runtime's row/capacity limits, JCLS and the exact source namespace/pool are checked before root publication. This component does not implement an arbitrary native-pointer sandbox.

The owner contains its native header at 0, thirteen callback tokens at 256, Vulkan4096 at 4096, 128 CallbackRecord64 entries at 8192 and 256 EventRecord128 entries at 16384. Its remaining space is reserved. Java oops are excluded from the owner and event records.

The immutable Pool192 has magic `CWGP`, ABI 1, bytes 192 and callback capacity 128. Pointers16/24/32 are the heap cell/RTYP/JCLS. Pointers40/48/56 are the exact root bank/record bank/thirteen callback-kind rows. Epoch64 and namespace72 must match every native Site64 and the initialized owner. Owner80 and root-span88 are exact module symbols. DWORD96 is the source type capacity, followed by root cells130, kinds13 and the enabled decoder/dispatcher mask. Pointers112/120 are reserved zero in this version. Pointer128 and DWORD136 identify the internal Site64 table and count; DWORD140 is row bytes64. Remaining bytes are zero.

Each KindRow32 contains kind, ready flag, original interface TypeID and source argument count as four DWORDs, then the source TypeDesc and typed-dispatch pointers. Unprovided rows emit zero pointers and remain unready. Original abstract `invoke` IDs are retained only as provenance. A real dispatcher must check/select the ordinary runtime receiver; it must not call the abstract method UID or a pending diagnostic.

Native Site64 has magic `CWST`, ABI1, bytes64, operation ID, native argument count, result policy, class/CP identity, method identity, epoch/namespace pointers and reserved zero. The current renderer emits **internal component operation sites** with explicit policy `0x80000001` and zero class/CP/method fields. The kernel requires those zeros; it does not manufacture placeholder Java IDs or claim that an original method/PC has been replaced. Installing actual adapters requires a separate admission and manifest with ClassSHA, CodeSHA, PC, full original descriptor and adaptation rule. Public call validation requires exact membership in this immutable table.

CallbackRecord64 contains state/kind, generation, opaque closure token, root index, interface TypeID, typed dispatcher, registered-reference count and in-flight count. Window and closure tokens are tagged generation values; they are not HWNDs, function pointers or Java oops. Stale tokens are rejected. The source adapter must distinguish a rooted CallbackI target from the concrete `GLFW*Callback.createSafe` wrapper expected by original Java. It cannot return a lambda oop as an unrelated concrete wrapper.

## Component operations

| ID | Operation | Native arguments |
|---:|---|---|
| 1 | initialized-platform query | none |
| 2 | create same-owner Vulkan window and subclass | native VulkanConfig64 pointer |
| 3 | ready query, without a GLCapabilities object | window token |
| 4 | create typed closure and strong root | callback oop, kind |
| 5 | set/clear callback; return previous closure token | window token, kind, new closure token or0 |
| 6 | free an unregistered, non-in-flight closure | closure token |
| 7 | bounded one-message-at-a-time pump/drain | window token, limit1..256 |
| 8 | drain existing records | limit1..256 |
| 9 | actual client/window rectangles | window token, disjoint writable32 bytes |
| 10 | read close request | window token |
| 11 | set gateway close request | window token, canonical boolean |
| 12 | native validated title span | window token, UTF16 pointer, units0..255 |
| 13 | QueryPerformanceCounter seconds, double bits in RAX | none |
| 14 | remove hook, then close Vulkan/surface/HWND | window token |
| 15 | terminate only when registrations/roots/queue are empty | none |
| 22 | internal acknowledged event-error abort | window token, exact sticky error |

Other operations return unsupported. In particular, the gateway cannot use635's clearing `present` as original `swapBuffers`, and does not implement rendered-frame submit, resize, vsync or fullscreen.

The lower Win32 close request is read-only. `should_close` is the OR of that flag and the gateway's own flag. Setting false while the lower flag is already true returns unsupported and leaves both states unchanged; the gateway never reports success after failing to clear the effective request.

## Root, event and exception lifetimes

`boom_client_window_callback_roots` contains 130 QWORD cells. Cells0..127 strongly retain allocated callback closures, including old unregistered closures returned by setters, until explicit free. Free refuses registered or in-flight callbacks. Cells128..129 are temporary dispatch references. `boom_client_window_callback_span` is the ordinary Span16 `{cells,130}` descriptor. This span is registered only in the current native fixture; **the actual VM graph has not yet registered it**.

Root mutation uses an exclusive SRW lock. A root snapshot may run on a foreign OS thread and holds a shared lease, with an explicit OS-thread claimant to detect recursive begin. Same-thread setters/free/poll while that lease is held return busy before attempting exclusive acquisition. No registry/root/GPU lock remains held over Java or Windows callbacks. A callback returning with an unclosed lease retains its dispatch root and cleanup obligation; ending that lease can finish the deferred cleanup. Callback return and the foreign lease end can both attempt cleanup. The finish helper rechecks and claims the pending flag under the exclusive lock, so only one caller clears the dispatch root and decrements its owner/closure counters.

These leases stabilize this bank only. The existing collector is explicit and quiescent: it still requires stable live-frame roots and global worker quiescence. A lease, native register or native stack address is not an oop root, and this component does not introduce automatic concurrent safepoints.

The Windows hook queues only bounded native scalars. WM_SIZE reserves space for both size callbacks before publishing either. The dispatcher looks up the current registration at dispatch time, so a setter made by a preceding callback affects later records. It commits an event once before invoking its callback. A thrown callback preserves the exact Context32 it produced, releases temporary roots/leases and stops before further events; it is not called again on retry. Unsubscribed events have no callback to invoke.

Incoming Context.kind or pendingThrowable preserves all32 bytes and causes no event consumption, registration or GPU work. The typed AOT ABI is `(Context RCX,QWORD argv RDX)`, with rooted callback receiver at argv0 followed by exact J/I/Z/D source slots. All thirteen source callback signatures return void. Controlled native tests of raw failure propagation do not claim to construct a Java Throwable.

Overflow is sticky error122. It does not silently turn missing events into success. Internal operation22 requires all window callbacks unregistered and an explicit acknowledgement of the recorded error. It reports the number discarded while retaining the error status; it is an error-abort path, not a GLFW events-processed success. Actual VM fatal cleanup after full unwind/worker stop, including this acknowledgement, remains an integration dependency.

## Verification and remaining production work

`scripts/client-window-gateway-source.py` parses source Classfiles, checks the public abstract interfaces, original loader/ClassSHA/signatures and emits zero production entries when actual AOT admission is missing. It builds actual/canonical component COFF and compares all runtime sections, symbols, relocations and unwind. The unchanged635 objects are linked into an independent fixture with the exact existing ASM heap/runtime DLL. A separate data-only COFF checker verifies readonly metadata without inventing a code unwind section.

The native suite verifies its own hidden HWND, real subclass chain and original user data, exact scalar argument order, real GC inside controlled callbacks, GC collection after explicit free, root-lease/thread/source-site/argument/domain guards, full pending Context, callback-error FIFO, explicit queue overflow/abort and complete native window/heap closure. Win32 events and test-only API delegates force a real foreign `roots_end` and callback return to reach the same exclusive SRW lock before either acquires it. Lock-held observations prove one pending-to-clean transition, zero final counters and cleared temporary roots, without timing sleeps or calling a private finish helper. The delegates call the real OS functions and do not patch production instructions or owner/root state. Another test-only delegate makes one hook-removal call fail, proves ownership is retained and then calls the real Windows removal function on retry. The suite sends synthetic notifications only to that HWND; no desktop input, ShowWindow, account access, Guest or GLFW-C/OpenGL runtime is used. The frozen635 GPU test matrix is not repeated.

Before any original Java startup claim, production still needs the exact source adapters for GLFW initialization/function tables, callback address/CIF/wrapper operations and GL-capability/query seams; real selected AOT interface dispatchers; actual VM root-span/snapshot and teardown wiring; all required OS event decoders; platform monitors/DPI behavior; and resource/draw/rendered-frame APIs. Original Main has not executed this gateway, and `full_game_ready` remains false.
