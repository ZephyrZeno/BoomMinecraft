# Controlled monitor cleanup after an unrecoverable VM error

`native/runtime/monitor_error_abort.asm` supplies
`boom_monitor_abort_error_owned(heap, Context32, outReleased, authorizedStopped)`.
It is an internal process-owner operation for a fully unwound, stopped VM. It
does not implement Java exception handling, `monitorexit`, Thread.exit or normal
shutdown hooks. The old `monitor_abort.asm` and its B001/B002 domains are unchanged.

The admitted Context has kind20, depth0 and no pending Throwable. All32 Context
bytes, including the original PC, method and VM-plan word, remain unchanged.
The caller must already have stopped and joined every VM worker and returned
from all Java frames/callbacks. Only that source-bound boundary supplies
`authorizedStopped=1`. The kernel does not stop threads or certify the caller's
shutdown protocol. A depth other than zero, a pending Throwable, another kind
or another authorization value rejects the request.

This boundary is needed because an unsupported VM operation with no bound
Throwable factory can return kind20 through the compiler's error path. Java
catch-all handlers only match a real kind16 pending Throwable. Explicit
monitor-release bytecode in such a handler therefore does not execute. Ordinary
synchronized-method envelopes already release their acquired monitor after the
body returns; the trace-frame leave operation has no monitor responsibility.
No error kind is changed to imitate a Java Throwable or a B001/B002 source stop.

## Native contract

The Windows ABI arguments are heap in RCX, native Context32 in RDX, an aligned
native output QWORD in R8 and the authorization value in R9D. Context and output
must not overlap, and neither may reside in the managed heap. The output must
be dedicated native status storage outside all registered oop-root banks; that
last source-binding obligation belongs to the caller. There is no allocation,
Java callback, new root bank or persistent service state.

The service takes the existing monitor registry lock and validates the complete
active Monitor32 chain before changing any node. Every node and strong object
must be a live block in the actual heap; the node must have the original MONR
tag, two reference slots, a sufficient payload and zero reserved field. All
depths and waiters are summed and must exactly equal Heap.Q112. Only nodes owned
by the current OS thread, with positive depths and no waiters, can be retired.
An unowned node with a waiter is a valid busy state and cannot be released by
this service. Foreign owners also reject the entire transaction.

After successful full validation, a second pass clears each real owner/depth
and its monitor-only strong reference, removes the active node, and puts it on
the existing idle-node list. The total is reduced by the actual acquisitions
released. The output is written only after the complete operation succeeds.
The lock spans both passes and no callback or allocation occurs under it.

The status is0 on success,87 for invalid arguments/accounting,50 for unsupported
monitor metadata, or170 for busy ownership/waiters/lock acquisition. Rejection
preserves Context, output, nodes and acquisition counts; acquiring/releasing
the registry lock is the sole transient bookkeeping change. Empty repeated
cleanup succeeds with a released count of zero. The old monitor-zero gate must
still observe an actually empty registry before other owners, roots and the
heap are destroyed.

The process entry should call this operation after its existing worker
stop/join and native-drain steps, before the strict monitor gate and hidden/
MHIO/MHRO owner close. It must retain the captured first-error Context and
exit70, record released acquisitions separately, and preserve the observation
of ownership at the stop. A failed abort follows the existing strict refusal
path and leaves the VM memory intact for process teardown. A live first-error
debugger stop is too early to call it: background Object.wait registrations
may still be present there.

For the existing TracePool48 ABI3, the entry additionally checks magic TRPL,
ABI3, state2, a valid TLS slot, nonzero bounded row count/row pointer, zero
reserved fields, leases.Q32=0 and closing.D40=0. `TlsGetValue(TLSslot)` must
return null for the current thread, with no TLS error. Calling `boom_trace_head`
with the failed Context is insufficient: that API returns null immediately
when Context.kind is nonzero. These checks occur after worker join and Java
unload callbacks, with no new Java execution before abort. TracePool release
remains at its original later teardown point.

## Verification scope

`tests/monitor_error_abort_native.py` accepts explicit runtime DLL/import-library
paths and creates a fresh project `.boom` or `dist` output. It builds the actual
and canonical small DLLs, compares complete normalized COFF and full PE bytes,
then owns a bounded native child. No test helper is imported from an ignored
directory. Existing runtime `monitor_enter`, `monitor_exit`, heap and GC services
execute directly.

The native component passed12 groups/25 requests: exact node retirement,
recursive ownership, empty repeat, fatal/depth/pending/authorization boundaries,
output alias rejection, full-list corruption/accounting/cycle rejection, a real
foreign OS owner, a real blocked native waiter, explicit-root retention and GC
withdrawal, and four independent OS-thread owners. All heaps and threads closed.
These are controlled native fixtures. They do not execute original Java finally
blocks or prove the final process-entry stop/join binding. Actual Main remains
failed until its original runtime error is independently implemented.

## Actual process-entry verification

The following 317-object image binds this kernel immediately before the original
strict monitor gate. It first observes completed worker stop/join and Java unload,
then validates TracePool ABI3, zero leases and a null current TLS frame with no
TLS error. The separate `monitor-error-abort.bin` native96 report records the
boundary and actual release independently of the unchanged original576 report.

In the actual original initialization run, one current-owned acquisition remained
after worker shutdown. The service retired that acquisition: before1, released1,
after0 and status0. The original prejoin monitor snapshot remains1. Context kind20
and exit70 remain unchanged; Main initialization and entry are still incomplete.
The existing strict JMAP and NMWO resource parsers passed without changes, and the
original cleanup flags reached7 with cleanup error0. Hidden-Class, MethodHandle,
registry, frame, heap and native-resource teardown followed the existing order.
This verifies failed-process cleanup, not successful game startup or Java finally
semantics for the unsupported operation.
