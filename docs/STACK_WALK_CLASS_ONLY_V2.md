# Class-only StackWalker v2

`native/providers/stack_walk_class_only_v2.asm.inc` is an independent revision of
the original Class-only kernel. The old fragment remains unchanged. The public
service and SWCP144/1 layout are unchanged; the current-source producer supplies
the current pool and the two original native Frame adapters separately.

The supported request is a normal platform-thread `CallerClassFinder`, mode 6
(`FILL_CLASS_REFS_ONLY | GET_CALLER_CLASS`), null continuation scope and
continuation, and a normal Class array with two reserved slots. The service reads
the actual same-Context TracePool3/Node2 chain, removes the source-defined walker
prefix and explicit skip count, and fills ordinary JCLS Class mirrors. It calls
the complete original Java `doStackWalk(JIIII)Object` entry through SWCP.Q120.
Java retains its own anchor, frame-buffer, reflection and MethodHandle filtering.

Generated flag 4 and unbound flag 128 still report unsupported 20. Represented
hidden flag 16 is filtered under the existing protocol. Other stack-walk modes,
virtual threads, continuation traversal and a first caller-sensitive candidate
remain outside this implementation. No fixed caller Class or synthetic empty
stack is returned. The current 366 observation contains no generated, hidden or
unbound rows and needs no change to these boundaries.

## Error and anchor lifetime

Either Context.kind at D0 or Context.pending at Q16 indicates an existing error.
The service checks both before dereferencing the pool or argument vector. It also
checks both after Context-aware runtime and FMAP calls and before consuming a
nonzero helper return. An incoming error returns zero and preserves all 32 bytes.

An owned generation identifies an active stack record. Once published, every
path goes through native unlink, including a pre-callback error. The complete
callback Context takes priority over cleanup errors, including pending-only
errors with either zero or nonzero callback RAX. Cleanup always removes the
record and clears slot 0 of the original array. A successful callback Object is
forwarded only when kind and pending remain zero after cleanup.

Continuation lookup first searches the owned list and verifies the current OS
thread, Context, pool, receiver, source Thread and mode. It never dereferences a
caller-supplied numeric anchor. A resized buffer must copy the reserved Thread
marker, and the next fetch advances exactly once past the preceding final frame.
The fetch result is an end index. Only the original anchor-bearing buffer's magic
is cleared by final unlink; a resized Java buffer follows the original Java
lifetime contract. Nested walks require distinct source receivers and buffers.

## Collection boundary

The current heap allocator does not invoke the collector or retry allocation
through collection. Allocation failure returns to its caller. Class mirrors are
published in the normal JCLS root bank. In the original Java path the receiver
and initial array are native arguments of the still-active compiled Java caller;
the receiver also owns its source frame-buffer object and source Thread through
normal reference fields. These reachability relationships do not constitute
registration of native stack memory as collector roots.

The active Record128, including receiver, Thread, original/current arrays and
callback result, is **not** a registered GC root bank. Collection remains
explicit and quiescent. This revision neither registers roots nor permits
collection during a callback. It does not claim concurrent or callback-triggered
GC compatibility. A future change would need a joined root publication and
snapshot-lifetime protocol, rather than treating registers or native stack
addresses as roots.

The exact final `CallerClassFinder` normally consumes frames in original Java
and does not call the general StackWalker user Function. It allocates a small
Class array and may box an Integer or resize a buffer. The pinned debug path
uses the `stackwalk.debug` property and replaceable `System.out`/`System.err`;
that path can invoke additional Java code. No assertion that all callbacks are
incapable of requesting explicit collection is made.

## Native test CLI

Root owns production assembly, fixture assembly, linking and execution. The
CLI in `tests/stack_walk_class_only_v2_native.py` accepts explicit immutable
production candidate and verification files.

1. `--build-fixture --runtime-dll PATH --runtime-library PATH --output FRESH`
   builds one actual/canonical fixture pair using the exact code objects. The
   production readonly pool and Java Frame facades are checked separately and
   are not linked into the controlled DLL.
2. `--fixture-verification PATH --validate-inputs --output FRESH` validates
   direct input identities without loading a DLL.
3. The same command without `--validate-inputs` runs the finite native cases.

Every command also requires `--candidate PATH --verification PATH`. Outputs must
be fresh project `.boom` directories. The fixture creates normal objects and
reference arrays in the real ASM heap, uses real RTYP lookup, JCLS mirrors and
Trace TLS, and initializes Java object fields only in ASM. Its compact type IDs,
Thread registry and callback are controlled fixtures; the latter is deliberately
not named `boom_m43024`. Object forwarding, error propagation and anchors are
component protocol tests. They do not execute the original Java consumer or
verify its final caller result. Original callback execution and complete game
startup require separate actual-image evidence.

The matrix covers incoming kind/pending before unreadable pool/argv addresses,
nonzero helper returns carrying pending-only errors, callback first-error
preservation despite corrupt magic, normal cleanup errors, continuation batches,
nested anchors, expired anchors and the unchanged generated/hidden domains.
It never invokes a collector while native records are active.

The result's `top_level_requests` counts host-initiated requests. It is not a
total of all production service invocations. The successful continuation and
nested cases separately report one known controlled internal request each.
The controlled TracePool starts with TLS slot `FFFFFFFF`, as required for an
unallocated real Trace pool, including a case that exits before any Trace enter.

The helper shims delegate through two explicit test-metadata function pointers,
`fixture_sw_real_runtime_type` and `fixture_sw_real_class_load`. The host fills
them from exports of the already hash-validated runtime DLL before any shim is
used. They are not Java heap fields. This avoids importing a second strong
definition for the same symbol that the controlled shim defines. The first
fixture A importlib duplicate-definition LINK failure is retained separately;
it did not execute the kernel or alter the production machine objects.

Each controlled Trace chain obtains a real root lease through
`boom_trace_enter` at temporary Context depth 1, using the existing represented
hidden16 fixture row. The host restores the complete input Context and depth
before entering nested nodes. Cleanup leaves the nodes in reverse order, then
leaves the root through the real runtime, verifies zero leases and an empty TLS
head, and restores the callback's first complete Context32. No ready state or
lease count is assigned by the host. A root is scoped to one `with` statement and
its current Context address; replacing the Context between test iterations cannot
leave an old root attached. This hidden fixture seed is filtered and adds no
business caller result. Fixture C's earlier missing-root Native failure is kept
as a separate historical failure; the production and C fixture objects are reused.

Reusing fixture C after a host-runner revision requires a new, explicit
compatibility receipt. Its sole historical input rebind resolves the previous
runner to the same-digest publication snapshot. The parent fixture verification,
current runner and exact source diff are direct inputs. All production, fixture
ASM/object/image and runtime artifacts retain their original identities; the
runner rechecks complete fixture COFF and complete PE equality. No blanket
source-pin exception is used.

Before closing a failed case, the runner records only known controlled test
memory: Context32, last return, test state, production counters/active anchors,
the eight original array slots and Trace header. A cleanup failure is recorded
separately and does not replace the original case exception. No game memory,
environment values or account payloads are inspected.


## Verification and current image

Nineteen original-source checks pass. All three production roles have equal
complete actual/canonical COFF, including the readonly 160-byte prefix/SWCP
contribution and its fifteen typed pointer relocations, six service unwind
entries, and the two original native Frame adapters. Both adapters preserve
incoming pending errors and the first full Context32 across Trace cleanup.
Only the old 43032 and 43033 diagnostic tails are removed: 38 code bytes and four
relocations. The complete remaining code, rows, strings, symbols and relocation
semantics are preserved. Native 43005 remains the separate mode-check provider.

The controlled fixture's complete actual/canonical PE pair is equal. Eleven
groups pass with 40 top-level service requests; the two known callback-internal
requests are reported separately. These tests use a controlled ASM callback and
Thread registry, real ASM heap/RTYP/JCLS/Trace operations, and explicit quiescent
collection policy. They do not execute original Java 43024, the production native
facades, callback-triggered collection, or the complete game.

The independent actual-image admission passes with 369 objects, 94 metadata
roles and 35 root spans. One diagnostic object is replaced and three objects are
added; the other 365 object references, namespace, signature coverage, original
entry, factories and runtime DLL remain unchanged. The two added exports expose
only the active count and counters for bounded observation. No graphics object,
FORCE option or symbol alias is added.

The admitted image completed one natural initialization run: exit 70, kind 20,
no diagnostic row. Its retained Context is method 47313, PC57, after unwinding;
this is not evidence of the first error writer. System phase3 returned. Main
initialization-completed/called/returned flags remain zero. The unchanged strict
resource parsers and input checks pass; cleanup flags are 7, cleanup error and
final held-monitor count are zero. The original callback return and final CallerClass are now observed as detailed below. Full StackWalker modes, client graphics,
world creation and complete Minecraft launch remain unfinished.


## Actual original Java callback

A single owned two-point hardware observation completed naturally with exit70.
The independently checked callback record belongs to the watched Main Context:
kind and pending are zero; the returned normal Integer4556 contains value2; the
normal CallerClassFinder4664's caller field equals the canonical JCLS.Q16 root
for Class49839, net.minecraft.server.Main. Its Class4484 header is also verified.
SWCP.Q120 is joined to the intact original private Java43024 entry and its Code.
This records an actual original AOT-Java callback return, separately from the
controlled native fixture. The trigger is during unlink, before generation and
Thread-magic clearing, so this intermediate snapshot is not a full cleanup or
final-native-return witness.

The later first kind20 writer is the HCD5 set_error instruction at RVA149565699,
with the observed after-IP149565701 and RAX20. Actual source-bound Trace rows
begin with native41577, Java43984@17 and ClassDefiner47313@57. At that later point
the stack-walk active count is zero; firstCalls1, ClassMirrors2 and cleaned1 are
observations rather than Java-success counters. Nineteen hidden definitions
remain complete: sixteen original initializers and three NoWork entries. A
later bounded capture identifies this image's next request as the same504-byte
InjectedInvoker in a distinct ProviderUtil lookup domain. The subsequent
371-object integration observes that new domain reach NoWork state2 with an
independent Class mirror, then captures a different540-byte PrivilegedAction
lambda as the next missing template. Those later checks are recorded in
[InjectedInvoker domains](INJECTED_INVOKER_DOMAINS.md); they do not widen this
callback observation or establish complete game startup.

The observation reads 908 additional callback bytes and 1400 additional bytes
for counters and up to sixteen Trace nodes. Only the two selected debug slots
and their DR6/DR7 bits are changed and restored on eight live threads. No program
code, Context, heap object or metadata is written and no desktop is automated.
The default observer preparation initially caught an incorrect JCLS.Q24
directory selection; the corrected plan proves the actual Q16 mirror-root grid
from COFF ADDR64 and the complete PE before any Guest was started.

The unchanged natural run still has zero Main initialization-completed/called/
returned flags and passes strict resource checks. This new evidence covers the
original class-only callback; other StackWalker modes, callback collection,
client graphics, worlds and complete Minecraft launch remain unfinished.
