# Source admission for the observed static Void LambdaForm

## Generic named MH static entry

`lambdaform-mh-static-entry` is a separate metadata-source profile for the same
bootstrap `LambdaForm$MH`, flags10, ClassData LambdaForm, one `_D_0` static
reference and real initializer lifecycle. It extracts the sole ordinary static
method name and complete descriptor from the Classfile rather than adding each
generated name to a whitelist. Entry ordinal0 and `<clinit>()V` ordinal1 are
retained, with their exact Code and annotation-derived Frame records. Legal
ordinary names, full descriptor structure and the static parameter-slot bound
are checked; opcode/type verification is still the compiler's task.

The actual888-byte input declares `collector(Object,Object,Object)Object`
with37 original Code bytes. It allocates and fills an original Object[] in that
Java body, so accepting its metadata does not claim the array call/bytecode path
has executed. Its twelve-byte initializer and LF ClassData source domain remain
unchanged. The old fifteen templates,120 slots and240 methods are retained
exactly. The earlier `lambdaform-mh` and named DMH/delegate profiles keep their
original guard behavior; they do not implicitly accept a new entry name.

Source tests cover arbitrary ordinary entry names, unchanged descriptors and
annotations, initializer order/count, nonstatic/native entries, D0 mismatch,
bad names/descriptors, changed Code/Frame metadata, and the separate profile
boundary. The ordinary member projector already reads real Classfile method
names and slots; its algorithm requires no name-specific extension.

## Twentieth captured static reference entry

The later890-byte `LambdaForm$MH` is admitted by the existing generic
`lambdaform-mh-static-entry` frontend without adding an entry-name whitelist or
changing a Java body. The source declares `invoke(Object)Object` with30 Code
bytes and the original12-byte `<clinit>()V`. The ordinary entry has one raw
argument, while its internal CP28/PC26 `invokeBasic(Object,Object)Object` has
two user references plus its MethodHandle receiver. Those are distinct call
contracts. The three original Species_LLL reference reads keep field IDs28448,
28447,28446 and their48/40/32 payload offsets.

The actual353-to355 composition retains all previous19 templates/152 identities,
including the two-field instance Lambda's NULL ClassData and NoWork initializer.
It reserves eight new static classes111967..111974 and16 methods536751..536766.
The namespace capacities are111975 types,536767 methods and195111 fields.
The new static/failure bank adds16 root cells; the full native snapshot grows
from33 to34 spans with a600-byte aligned Win64 frame. The selected provider
subtable is23-to24 spans, in addition to10 builtin spans. Complete source and
COFF checks protect all other native entry procedures and unwind records.

Readonly CP Class identities are joined to the locked bootstrap source type
index and the compiler's original Classfiles. The source Code, actual support
helpers, self identities and all188 complete BSGN1 consumer keys are checked
against the same namespace. Static invoke/clinit entries remain outside the
ordinary virtual-invocation directory; no fabricated virtual native body is
introduced. The additional CP28 bridge is real support code, so the support
unit has24 FRAME procedures, including eight initializer, eight Class-literal
and eight signature-polymorphic bridges, with288 bytes of `.pdata`.

The resulting actual355 program linked successfully. Its natural execution
exited86 at pending signature-polymorphic row5185. A hardware-register-only
observation confirmed17 successful dynamic definitions:15 original Java
initializers and two NoWork definitions. New template19 has nonzero equal
ClassData/static D0, zero failure root and initialized Class state; this is
initializer evidence, not evidence that every generated entry body executed.
The next source call is `ServiceLoaderUtil.callServiceLoader`, method510938,
PC75/CP113, `MethodHandle.invoke()PrivilegedAction`. Its declaration is the
adapting `invoke`, UID46745, rather than `invokeExact` UID46744. Existing exact
and Basic services do not establish that adaptation contract.

System phase3 returned, but original Main initialization/call/return remain0.
Strict resource reports passed with cleanup error0 and no held monitors.
No renderer is linked into this graph, no account-required client was run and
no complete client/world launch or independent PE relink is claimed. Build
inputs, original Classfiles and detailed receipts remain in ignored `.boom`.

The next captured939-byte `java/lang/invoke/LambdaForm$DMH` has original entry
`invokeStatic(Object,Object,I,Object)V`, access8 and18 Code bytes. Its internal
CP24 call atPC14 is the original static signature-polymorphic
`MethodHandle.linkToStatic(Object,I,Object,MemberName)V`. It ends atPC17 with
`return`. Its initializer is the original12-byte ClassData initializer. The
single static final `_D_0` remains a LambdaForm reference; lookup4925, bootstrap
loader/module, ClassData4925, flags10 and initialize1 are unchanged.

`scripts/derived-class-namespace-source.py` and
`scripts/derived-class-runtime-source.py` share the same explicit DMH descriptor
static-entry domain: the preceding `(Object,Object,I)Object` entry and this
`(Object,Object,I,Object)V` entry. They preserve original descriptors, Code
bytes/hashes, annotation-derived Frame flags and all retained identities.
Other input scalars, primitive results, erasing I to Object, and other hidden
definition flags are not enabled by this change. The original MH profile is
unchanged. Namespace reservation remains source-only; it does not define or
execute a Class.

The namespace producer adds only a descriptor validation step before its
unchanged reservation/output logic. The runtime producer changes only method
admission; its nineteen source emission algorithms and UFMP dimension handling
are unchanged. A Void method result does not add a primitive field,
change the static reference layout or replace any earlier method body.

Actual executable support still requires the compiler's original Void stack
effect, matching mode3 Site return metadata and an independently verified ASM
Void return path. No object result, boxing, ordinary Code0 native body or
reflection adapter is inferred here. The existing HCD ABI3 needs another exact
template and fresh source-bound identities, not a relaxed name/byte guard.

`tests/derived_class_void_source.py` exercises both producers through real
Classfile parsers and isolated JSON/ASM source fixtures: fresh namespace IDs,
Void descriptors/Code, previous Object-result DMH and MH profiles, exact scalar
limits, original flags, Code and Frame checks. Its synthetic parent/source
metadata is not a linked-PE or original-Java execution claim. Actual captured
input and retained-template compatibility are checked separately during the
development source handoff. These source checks run no assembler or Guest.

## Independent Special profile

The following captured979-byte DMH template has a static Java declaration
`invokeSpecial(Object,Object,Object,I,Object)V`, access8 and20 original Code
bytes. CP24 atPC16 is the original static call
`MethodHandle.linkToSpecial(Object,Object,I,Object,MemberName)V`; it preserves
the receiver as the first raw Object and the terminal MemberName as control.
Its ClassData initializer and single static LambdaForm field have the same
source shape as the preceding template.

Namespace option `--profile lambdaform-dmh-special` admits this exact
descriptor and method name. The earlier static profile still admits only its
two original descriptors. This extension preserves I and V, rejects other
scalar/results and definition flags, and changes no source emission algorithm.
The source test also checks independent profile admission, fresh identities,
original Code/Frame and rejection of an incorrectly named static entry.
Existing signature dispatch/cache services and the actual target's access,
receiver and entry availability require separate component/graph evidence;
no target is inferred from the Classfile's symbolic call alone.

## Independent MH delegate profile

The later captured863-byte `java/lang/invoke/LambdaForm$MH` declares
`delegate(Object,Object,I,Object)V`, static access8, with21 original Code
bytes. PC4/CP16 calls `DelegatingMethodHandle.getTarget()MethodHandle` using
ordinary `invokevirtual`. PC17/CP22 then calls
`MethodHandle.invokeBasic(Object,I,Object)V`. The raw latter request has four
arguments including the returned MethodHandle receiver; I is a scalar and V
does not produce an object result. The initializer remains original ClassData
Code with a fresh self Class and own static LambdaForm reference.

`--profile lambdaform-mh-delegate` checks that exact Class name, method name,
descriptor and static declaration. It changes no namespace allocation or
nineteen-unit metadata emission algorithm. Old MH and DMH profiles keep their
domains. Source tests cover fresh identity, source Code/Frame checks, separate
profile names, unchanged hidden flags and scalar/result rejection. They do
not certify the virtual receiver's actual override, availability of its
ordinary target entry, or native frontend execution. Those bindings are
checked separately before the compiled original Java body is admitted.

## Special integer result

The subsequent captured936-byte DMH has the original static declaration
`invokeSpecial(Object,Object,Object)I`, access8 and15 Code bytes. CP24 atPC11
calls `MethodHandle.linkToSpecial(Object,Object,MemberName)I`; PC14 is
`ireturn`. The original ClassData initializer and one static reference field
retain their preceding shape. The existing Special profile adds exactly this
descriptor alongside its earlier Void descriptor. Other argument populations
and Z/J/F/D/reference results are not admitted for this new three-Object entry.

Both source APIs change only the explicit Special descriptor tuple. The
namespace assignment and nineteen metadata emission functions remain unchanged.
Tests preserve original int-return Code/Frame identities, previous slots and
profile boundaries, and reject changed Code, flags and return descriptors.
Integer call results require the compiler and native Special signature path's
separate evidence. This source admission adds no boxing, object result root,
field or primitive type identity. Existing full BSGN keys still require an
explicit capacity rebase when the containing namespace grows.

## Existing MH spread declaration

The later1067-byte MH template still declares static
`invoke(Object,Object)Object`, has one static LF reference and uses the same
bootstrap definition domain. Its76-byte entry first calls original
`MethodHandleImpl.checkSpreadArgument(Object,int)` with expected length2,
then casts the argument to Object[] and executes `aaload` for elements0 and1.
Species_LLL fields supply three handles. The first two invokeBasic calls share
CP30 atPC35/52; CP38 atPC72 combines their results. ClassData initialization
remains a separate original12-byte body.

This shape needs no namespace/runtime API change. The existing MH profile
preserves the full Code and Frame records, including duplicate CP uses. Its
admission does not prove the helper's native/Java closure, array exception
behavior, binding of Species fields or execution of the original three calls.
Those obligations stay with their existing source/compiler/native providers.
The source tests add a small valid reference-array Classfile body to check that
array Code is preserved and cannot be relabelled with another Code/Frame.
They are metadata-source regressions, not execution of the captured spread form.

The later `caller-sensitive-injected-invoker` profile is an independent source
domain. It admits two static original entries with Object[] parameters and no
fields or `<clinit>`, using explicit named-definition/lookup source evidence.
It does not change the LF static/Special/delegate descriptors or their flags10
domain. Its metadata uses the real app loader/module, source-proven nest host
and normal null-initializer NoWork state transition. Full domain and interface
details are in `DERIVED_CLASS_RUNTIME_SOURCE.md`.


## Observed static entry with zero-user Basic call

The subsequent820-byte LF Class declares static `invoke(Object,Object)Object`
with16 original Code bytes and the original12-byte ClassData initializer.
The entry loads Species_L4874 `argL0` through CP16 atPC4 (original field28433,
payload offset32), then calls `MethodHandle.invokeBasic()Object` through CP22
atPC12. The user vector is empty; raw argv still contains exactly the real
MethodHandle receiver. The unused second Object stays in the original entry
descriptor and Java Frame/reference maps. No Object parameter is fabricated.

The generic static compiler already supports this Code. The support renderer
now permits the zero-user vector only at a Basic mode2 call site, emits NULL
Site64.Q32 and omits the empty DWORD declaration. DMH and static-entry defaults
remain nonempty.38 source checks cover original Class/PC/CP, receiver counts,
return types and rejection boundaries. All20 older template outputs replay
byte-for-byte against their previous admitted assembly.

The new reservation appends template20 and eight identities111975..111982;
type/method/field capacities become111983/536783/195119. All160 older identities
and both distinct NoWork policies remain unchanged. The new root span has16
static/failure cells. The35-span snapshot uses616 stack bytes and the public
provider table grows24 to25 entries. The new private root is obtained through
the source-bound public span24, while the older private template19 stays at23.
The original188 ABI1 keys and separate ABI2 normalization record are fully
recanonicalized against the enlarged BSPC; neither a handwritten capacity key
nor a new intrinsic identity is substituted.

The actual363-object graph passed independent component and structural delta
checks:36 replacements, two new Code/definition objects,88 metadata roles.
The natural run advanced beyond the previous hidden-directory stop and exited86
at the original `StackStreamFactory.checkStackWalkModes()Z` native declaration,
method43005/diagnostic112282, source caller43006/CP28. A separate hardware-only
observation found19 successful definitions,16 original initializers and three
NoWork completions, including new type111975. Both template18 instances retain
NULL ClassData. Bank users/failures and final monitor count are zero; strict
resource checks pass. System phase3 returns, but Main initialization/call/return
remain zero. This is initialization progress, not complete vanilla/client/world
launch, execution of every reserved entry, or a full independent PE relink.
