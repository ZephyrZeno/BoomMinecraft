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
