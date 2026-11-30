# Signature-polymorphic CP call sites

`scripts/method-handle-sigpoly-call-source.py` projects an original, selected
MethodHandle call site and renders its immutable metadata and raw-argv tail
thunk. Parsing, type resolution and full BSGN canonicalization are explicit
dependencies. The module performs no selection, allocation or native execution.

`project_site(...)` takes locked original caller and MethodHandle Class bytes,
the CP/opcode, selected-method facts, a fixed BSPC type namespace and explicit
parser/resolver/canonicalizer APIs. It checks the original native-varargs
declaration and `PolymorphicSignature` annotation, every original instruction
using this CP, and each owning selected Class/Code identity. A native declaration
with no Code is provenance; it never becomes an ordinary executable target.

`invokeExact` and `invokeBasic` use distinct Site64 modes. The site preserves the
full parameter and return type IDs, including reference identity. It does not
replace full reference IDs with Object. `invoke` adaptation is unsupported.
The bound includes the leading MethodHandle: at most 32 raw argument slots.

`data_assembly(models, contract)` consumes an explicit MHFE160/MHSI64 ABI. Its
five source-bound field callbacks are MethodHandle.type, MethodHandle.form,
LambdaForm.vmentry, MethodType.rtype and MethodType.ptypes. Class initialization
and original MethodType/exception factory entries remain external dependencies.

Intrinsic `linkTo*` keys contain the complete canonical BSGN64 header and
argument vector, epoch, namespace, slot count, return type and exact final
MemberName or NativeEntryPoint. The canonicalizer is explicit. Its output must
be checked against the production basic-signature kernel before a source
candidate is accepted. The pure module verifies its source types and complete
packet shape; it cannot certify that an external callable executed that kernel.
Only Static/Special execution wrappers are currently accepted. A missing
published signature record remains a failure; projection does not create an
RMN, cache record or managed root.

`wrapper_assembly(model, pool_symbol=...)` preserves RCX Context and RDX raw
QWORD argv. Exact/basic sites load R8 Site64 and R9 Pool160, then tail-jump to
`boom_mhn_invoke_exact_external`. Static/Special sites load R8 canonical BSGN and
tail-jump to `boom_mhn_intrinsic_signature_invoke`. These are the existing
Context/argv convention; the thunks introduce no typed register ABI or Java
method/frame identity.

The first actual projection binds original (Class12416, CP86, opcode182) and
(Class4904, CP229, opcode184). The latter CP is shared by two selected original
methods, including DirectMethodHandle$Holder.newInvokeSpecial; both are checked.
One production canonicalizer call produced its complete 72-byte Special LMV
key. The actual/canonical three-unit proof independently checks 344 read-only
bytes, thirteen ADDR64 relocations, 31 bytes of tail instructions, five REL32
relocations and both leaf unwind records. No Java body, UID, Frame or root was
changed. The two existing diagnostic definitions require a separate exact
supersession before linking; this API does not edit a diagnostic catalogue.

The source fixtures in `tests/method_handle_sigpoly_call_source.py` encode small
Classfiles and use the original IR and annotation readers. They verify source
identity/selection, native annotations, full types, bounds, packet rejection and
the exact/basic/intrinsic distinction. They do not execute native code or a game.
Source/machine readiness is separate from frontend runtime tests, whole-image
linking, LambdaForm invocation and vanilla Minecraft acceptance.

## Batch wrappers and data append

`batch_wrapper_assembly(models, pool_symbol=...)` combines the existing
`wrapper_assembly` output into one executable unit. It preserves each complete
PROC/FRAME body and source order, deduplicates external declarations with exact
BYTE/PROC kinds, and rejects duplicate CP labels or conflicting declarations.
The returned evidence reconstructs each original standalone wrapper. It neither
adds a runtime pool nor edits a diagnostic catalogue.

For data, call the unchanged `data_assembly` with the original models first and
new models appended. The build must verify that the original complete ASM
without its final `END` is the new source prefix. It must independently check
the original data bytes, named relocations and symbol offsets against the
previous object; source concatenation alone does not prove physical layout.
The one existing canonical MHFE160 pool and field vector are retained. A common
epoch and namespace are still required by `data_assembly`.

The verified batch adds 534 original selected sites after the original two:
288 invokeBasic, 75 invokeExact, 118 linkToStatic and 53 linkToSpecial. Each
source site passed the same original Class/Code/type checks. All 171 distinct
Static/Special input keys were obtained from the existing production
canonicalizer. One replacement data object has 44,480 readonly bytes and 376
ADDR64 relocations, preserving the original 344 bytes, thirteen relocations and
all named symbols. One additional code object contains 8,949 instruction bytes,
1,431 REL32 relocations and 534 leaf unwind records. Original CP code objects,
Frames and roots remain unchanged. Diagnostic supersession and execution are
separate stages; these results do not demonstrate execution of all batch sites
or game startup.

Small batching guards are in `tests/method_handle_sigpoly_batch_source.py`; the
original 21 tests in `tests/method_handle_sigpoly_call_source.py` remain unchanged.
