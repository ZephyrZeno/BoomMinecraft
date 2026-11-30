# Reflective Method initialization of MemberName

`scripts/method-handle-method-init-source.py` projects original Classfiles and
normal-layout/Field64 facts into one immutable `MHMI96/1` pool. Its runtime
fragment is `native/providers/mhn_method_init.asm.inc`.

The export `boom_mhn_reflective_init_external(Context32*, rawargv)` accepts the
original native `MethodHandleNatives.init(MemberName,Object)` argument array.
It checks normal heap membership before inspecting the target tag. Method
targets enter the new static Method domain. Other targets, including null and
Constructor targets, continue through the existing
`boom_mhn_constructor_init_external`. Fields remain unsupported there. The old
constructor provider and the existing resolved-method owner are unchanged.

The Method branch reads `Method.clazz`, its declared slot and modifiers from
source-derived offsets. It resolves the canonical Class mirror and scans the
original per-Class NMTH range for that declared slot. NMTH ordinals are different
from declaration slots and MethodUIDs. `ClassMethodRange8.firstUID + slot`
provides the original UID after bounds checks. Source modifiers must match the
reflection object, and flags are `(modifiers & 0x1dff) | 0x06010000` plus the
trusted MHRM CallerSensitive byte. The mutable `Method.callerSensitive` cache is
not an authority. Parameter and return Class IDs, including primitive and void
IDs, remain in the original catalogue and Java reflection objects.

The original native-varargs signature-polymorphic declarations on MethodHandle
and VarHandle return with MemberName fields unchanged. Their erased native
declarations are not ordinary call targets. Ordinary instance Methods currently
fail explicitly; the separate MHVR source/query/interner domain is the intended
boundary for a later instance implementation. A signature gap or absent Code is
not made callable by this metadata operation.

For an ordinary static Method, only the original zero-field RMN Class is ensured.
The reflected method's declaring Class is not initialized. An existing owner
lease protects lifecycle operations, and a separate existing Scratch32 pair
strongly roots the input MemberName and Method across the RMN initialization
callback. The new normal RMN allocation is followed directly by the existing
`boom_mhn_method_owner_intern` commit, with no intervening Java callback or GC.
Every exit releases the scratch pair and owner lease. No root bank is added.

Before publishing either input in scratch, the opened owner pool must match
MHRM's actual pool pointer, heap cell, JCLS, RTYP, NMTH, Class-method ranges,
RMN descriptor/layout and source epoch. Its full Class/Method capacities must
match the current full MHRM capacities. MHRM's smaller signature-type prefix is
a separate value and is preserved. The NMTH Class/heap pointers are also joined
to MHRM. A mismatch fails before input-root or MemberName publication.

Only `MemberName.clazz`, `method` and `flags` are published after a successful
commit. `name`, `type` and `resolution` are preserved. In the original
`MemberName(Method,boolean)` constructor, non-null `clazz` branches to the Java
completion path, which writes `name` from Method.getName and supplies `type` as
the original `{returnType, parameterTypes}` pair when absent. It does not call
the still-unsupported native expand callback on that completion path. Java's
subsequent `wantSpecial` behavior is unchanged.

The immutable pool has the following fields:

| Offset | Field |
| --- | --- |
| D0/D4/D8/D12 | magic `0x494d484d`, ABI 1, bytes 96, reserved zero |
| Q16/Q24/Q32/Q40 | actual MHRM, actual NMTH, original Method layout, zero |
| D48/D52/D56/D60 | original Method clazz/slot/modifiers/root offsets |
| D64/D68 | original Method type ID, zero |
| Q72 | sorted source-proved signature-polymorphic declaration UID array |
| D80/D84/Q88 | array count, modifier mask `0x1dff`, zero |

The pool reuses current namespace objects. It does not duplicate NMTH rows,
change Java fields or IDs, grant reflective access, select Java Code, or claim
that a MethodHandle is callable. The caller must bind and validate the actual
NMTH/MHRM/owner input objects and the native registration update separately.

The original first observed Method target was
`MethodHandleImpl.checkSpreadArgument(Object,int):void`, holder 4944, declared
slot 10, UID 46816, source Code SHA256
`d9674cd508b3eac57f5fb8d8d240c292d9f38f43d28ed4f36f90f277aeb456b1`.
Its actual NMTH ordinal was 39708. These are recorded observation/provenance
facts, not constants in the source API or runtime service.

Source guards run with:

```powershell
D:/Dev/Python312/python.exe tests/method_handle_method_init_source.py
```

The source guard fixtures parse small original-style Classfiles. Native fixture
results separately describe their controlled normal-heap callback scope. Neither
those fixtures nor a successful COFF pair establish complete game startup.

The production C component passed24 native groups/41 requests, including two
original static declarations, the unchanged Constructor path, pending Contexts,
initializer-time GC with rooted inputs, real OOM without partial publication,
four OS threads sharing one RMN, and six mismatched-owner-domain rejections.
Typed-null Java exception construction remains outside the fixture's admission.

The following 318-object image replaces only native47021's callback relocation
and adds this component. Existing routing instruction bytes, table data bytes,
the old Constructor/owner objects and original Java Code stay intact. The actual
run reaches a subsequent 934-byte `LambdaForm$DMH` definition request; its first
unsupported site is the old hidden-Class nominal-name check, rather than the
previous Constructor-only Method-init layout check. The new Classfile includes
an integer parameter and a static `MethodHandle.linkToStatic` call, which require
a separate compiler/provider increment. It is not admitted by weakening the old
name check or calling the erased Code0 declaration.

The run still exits70 with Main initialization incomplete. Controlled fatal
cleanup succeeds and the existing strict resource parsers pass. These facts do
not establish execution of every reflected Method body or a direct observation
of the RMN root for each target in the actual full image.
