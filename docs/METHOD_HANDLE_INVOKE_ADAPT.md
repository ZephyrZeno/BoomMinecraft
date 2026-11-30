# MethodHandle.invoke reference frontend

`native/providers/method_handle_invoke_adapt.asm.inc` implements a separate
Context32 frontend for the original signature-polymorphic `MethodHandle.invoke`
declaration, UID 46745. The old exact/basic service and its source producer stay
unchanged. The source call retains its original caller, CP index, full descriptor
and Frame identity. An internal strict request does not rename the source call.

The supported caller domain is zero to eight reference parameters, excluding the
implicit MethodHandle receiver, and a reference result. Canonical array types are
references. Scalar parameters, scalar/void results and larger shapes return
unsupported kind 20 before Java callbacks. This boundary does not claim the full
set of MethodHandle adaptation conversions has been executed.

## Call and immutable records

`boom_mhn_invoke_adapt_external(Context32 RCX, rawQWORDargv RDX, MHIV128 R8,
MHIA128 R9) -> raw RAX`. The caller's argv starts with the MethodHandle and is
never rewritten. A null result with Context kind/pending both zero is successful.

MHIV128/1 has magic `0x5649484d`, bytes 128 and operation 3. This operation belongs
to the new magic/service. Its fields are:

| Offset | Value |
| --- | --- |
| D16 / D20 | User argument count / full caller return TypeID |
| D24 / D28 | Original caller TypeID / original CP index, 1..65535 |
| Q32 | Full argument TypeID DWORD span; NULL for zero arguments |
| Q40 / Q48 | Canonical source epoch / namespace |
| Q56 | Immutable BSGN2 normalization proof |
| +64 | Inline MHSI64/1 strict mode 1 request |

The strict shadow has identical count, full return, caller, CP, argument span,
epoch and namespace. Its reserved Q56 is zero. Every reference TypeID remains
full in these fields; loader-distinct types are not compared through erasure.

MHIA128/1 is exported by the source producer as
`boom_mhn_invoke_adapt_pool`, with magic `0x4149484d`, bytes 128 and maximum user
argument count 8:

| Offset | Value |
| --- | --- |
| Q16 / Q24 | Existing MHFE160 / its MHRM512 |
| Q32 | Original final instance `asType` entry, UID 46754 |
| D40 / D44 / D48 / D52 | 46754 / holder 4941 / declaration slot 12 / modifiers 0x11 |
| Q56 / Q64 | Canonical epoch / namespace |
| Q72 / Q80 | Existing current BSPC128 / MHCT128 |
| D88 | Reference-domain flag 1 |
| D92, Q96..Q120 | Zero |

The pool is immutable source-bound metadata. It must be the exported pool and
refer to the existing exported exact pool. Existing heap-cell, JCLS, RTYP, old
owner and epoch identities are joined before the first Scratch root. The source
producer binds the namespace; the runtime compares it with MHFE/BSPC rather than
inventing a namespace field in a heap header.

The BSGN record uses the existing pure kind-6 canonicalizer, ABI 2, with no tail
MemberName and no implicit receiver. The runtime regenerates the whole key and
compares every byte, including current capacity, epoch and namespace. It is an
ABI normalization proof only. This frontend does not create an intrinsic RMN,
cache entry, ordinary UID or resolved-success record, and the proof is accounted
separately from ABI-1 inline intrinsic keys.

## Execution and roots

The frontend checks the normal MethodHandle and MethodType layouts through the
existing field callbacks. It converts the live rtype and every same-length
parameter Class mirror through canonical JCLS reverse mapping. Class payload D0
is never used as a represented type ID. Fast-path equality requires the complete
return TypeID, parameter count and all parameter TypeIDs to match.

An equal prototype delegates to the unchanged strict-mode-1 service. A mismatch
first roots the receiver and all reference arguments using old MHRO Scratch32
tokens. It allocates a normal Class array, fills it with canonical mirrors and
calls the original MethodType factory UID 47337 with `(rtypeClass, Class[])`.
Factory metadata uses the existing MHCT and normal InitMap. The original factory
entry includes its static Class initialization wrapper.

The resulting normal MethodType is rooted, then the original public final
instance `asType` UID 46754 is called with `(receiverMH, expectedMT)`. Its exact
holder, declaration slot, modifiers, MHCT ready state and source entry pointer
are checked. It is not treated as a static factory and does not force a new
initialization of the target holder. The original Java method retains its own
virtual helper dispatch and conversion behavior.

The returned normal MethodHandle is rooted and becomes argv[0] only in the
private copy. The unchanged strict service rechecks its full MethodType and
executes the ordinary LF vmentry. It also checks the concrete reference result.
A reserved result root is populated before releasing the frontend roots.

All paths release acquired tokens in reverse order and leave the old-owner
lease. Incoming nonzero kind or pending preserves all 32 Context bytes without
calling helpers. A callback's pending/error is propagated through cleanup;
WrongMethodTypeException is not caught and retried. Success restores the caller
PC, method, depth and opaque QWORD. Malformed metadata is kind 7, unsupported
domain/resource admission is kind 20, null receiver is kind 4 and genuine heap
OOM remains kind 3. Existing callback errors retain their original kind.

The existing explicit, quiescent collector contract still applies. Managed
references are carried by real roots; native stack words are not GC roots. This
component adds no persistent root bank or mutable global state.

## Source, build and validation

`scripts/method-handle-invoke-adapt-source.py` projects the original declaration,
caller CP, complete types and source-provided final asType target. Its
`data_assembly` emits the immutable pool/request/proof; `wrapper_assembly` emits
the thin callsite wrapper; `runtime_assembly(kernel)` replays the complete native
unit. No local `.boom` path is required by that API. Standard ML64 actual and
canonical objects include complete sections, symbols, relocations and unwind
comparison.

`tests/method_handle_invoke_adapt_native.py` accepts explicit production
candidate, production verification and complete fixture verification. It
validates their direct artifacts and current source replay before loading the
DLL. `--validate-inputs-only` performs those checks without native execution.
The fixture uses the real normal heap, Class reverse mapping, MT/LF/MH objects,
MHRO roots and frozen strict-B object. Managed fixture fields are written by ASM.

The 646 native receipt covers 22 groups and 73 frontend requests: full-prototype
fast equality; full reference/parameter/arity mismatches; normal expected MT and
adapted MH protocol; NULL and concrete results; two callback collections and
root withdrawal; real WMT pending, complete Context propagation, init failure,
OOM, metadata/entry rejection, partial Scratch rollback and four OS threads
making 32 slow calls with shared immutable metadata. No production ASM change
was needed after the first successful pair.

MethodType/asType and LF target callbacks in this fixture are controlled ASM
implementations of the original calling protocol. The fixture does not execute
the original Java asType body, its conversion helper chain, the complete LF
graph or original game startup. Original callback source/entry/body/Frame
binding and whole-image execution have separate integration receipts; a source
binding is not evidence that a callback was executed.
