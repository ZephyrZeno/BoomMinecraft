# Hidden definition policies

`hidden_class_define_v4.asm.inc` adds HDCP256 ABI4 policy checks. The pure
`hidden-class-policy-source.py` renderer composes it with a privately renamed
copy of the complete original ABI3 implementation. ABI1/2/3 requests continue
through that original delegate. Their lookup, ClassData layout, bootstrap
loader/module, null domain, flags10, name, D0 and initializer rules remain intact.
`hidden-class-bank-policy-source.py` separately projects the source-bound bank
data and validates the captured profile. It allocates no namespace identities;
runtime Class/member metadata and compiled original Java Code are separate inputs.

ABI4 retains TemplateRow32, Slot64, Bank128 and Record128. Pool Q208 points to
one Policy64 per template; D216 is its count, D220 is64, Q224 is the existing
CLPD64 query pool, and Q232..255 are zero. The query pool must share the exact
JCLS, Access, heap-cell and RTYP pointers and full type capacity with this pool.
No protection-domain publisher or additional native root bank is introduced.

Policy64 contains these fields:

| Offset | Field |
| --- | --- |
| D0/D4 | Profile and canonical lookup TypeID |
| D8/D12 | Registered loader/module root indexes |
| D16/D20 | Exact definition flags and initialize mask |
| D24/D28/Q32 | ClassData mode, type and nullable normal layout pointer |
| D40/D44 | New Class flags and nullable-initializer policy |
| D48/D52 | Static root cells and source method count |
| Q56 | Reserved zero |

Profile1 retains the original LambdaForm contract, including typed nullable LF
ClassData, a real initializer and one D0 static root. Profile2,
`caller-sensitive-injected-invoker`, supports the captured two-entry zero-field
InjectedInvoker shape. It requires flags3, initialize=true, a source-bound
nonbootstrap lookup, registered nonnull loader/module identities, nonnull PD
equal to the unchanged shared query of that lookup, and ClassData exactly equal
to the canonical lookup Class. The PD comparison occurs before bank locks or
identity reservation. Its static root count is zero. A real NULL initializer
needs no failure cell; a nonnull initializer still requires a failure-root cell.
Initialize=true always calls the original Context32 initializer state machine,
including its NULL-initializer path to state2.

The raw Classfile name and definition name are separate source facts. The full
Classfile bytes are matched exactly; the requested name is checked against the
template's explicit NameSpan16. InjectedInvoker requires a nonnull requested
name. Repeated raw bytes for different caller domains are searched using the
complete bytes/name/lookup/loader/module policy tuple. An earlier nonmatching
policy consumes no identity and does not hide a later matching template.

ClassData is published before initialization. The existing canonical Class
roots, registered loader/PD roots and MHRO Scratch32 input roots protect objects
across callbacks. All native owner and bank leases leave through the original
finally protocol. Failure does not become a successful definition.

Run the pure composition guards with
`D:/Dev/Python312/python.exe tests/hidden_class_policy_source.py`.
The native component matrix uses controlled normal metadata and initializer
callbacks with real ASM Class creation, shared PD queries, GC and four OS
threads. It covers old ABI delegates, distinct definitions, request/metadata
rejection without reservation and complete pending Context preservation. It
does not execute the captured Java methods, prove caller-sensitive invocation,
implement hidden-class unloading or establish complete Minecraft startup.

## Captured reference lambdas: ABI5

`hidden_class_define_v5.asm.inc` adds the independent
`caller-captured-reference-lambda` domain. The
`hidden-class-captured-policy-source.py` renderer composes the complete ABI1..4
delegate with the new front. Only a pool explicitly declaring ABI5 selects the
new front. Old pool versions retain their original instructions and validation;
private symbol renames are the only changes to their composed machine prefix.
Pool, policy, template, slot, bank and record widths remain unchanged.

Profile3 describes a source-proven hidden nestmate in a registered application
loader. Policy64 requires flags7, initialize mask2, ClassData mode3, ClassData
type/layout zero, hidden Class flags2, nullable initializer1, zero static cells
and two source methods. Mode3 requires an actual NULL ClassData argument. A
nonnull argument, wrong name, lookup, loader, protection domain or flags cannot
consume a definition slot. The host protection domain still comes from the
unchanged shared query. Flags7 explicitly retain strong binding; this fixed
image implementation does not claim weak hidden-class unloading.

The captured 554-byte Class has two private final reference fields, a real
private constructor and a public interface method, with no `<clinit>`.
Namespace allocation, field layout, constructor reflection rows, interface
dispatch and compilation of those methods belong to the separate source and
compiler stages. This native definition service neither invents a factory nor
executes the constructor or interface method. Its NULL initializer uses the
existing NoWork transition without creating a D0 or failure-root cell. Normal
instance construction must also honor superclass initialization; this component
test does not establish that later call path.

Run its source guards with
`D:/Dev/Python312/python.exe tests/hidden_class_captured_policy_source.py`.
Native verification of the unchanged new production object covers the old
ABI1..4 matrix (34 groups, 43 requests) and the ABI5 matrix (25 groups, 36
requests). The latter checks NULL ClassData, fresh canonical mirrors, mixed old
and new profiles, invalid requests without reservation, complete pending
Context32 preservation, four OS threads defining eight independent Classes,
explicit bank exhaustion and real heap collection after publication. That
collection proves quiescent root retention and withdrawal of temporary request
roots. Captured Java Code, object construction, caller-sensitive invocation,
complete VM execution and Minecraft startup remain outside these tests.

The current 350-object image integrates ABI5 with the original captured Java
constructor/SAM assembly and the separate source-owned instance metadata. Its
original startup path has observed the new Class reach NoWork state2 with NULL
ClassData, no static/failure cell and the registered host loader/module. The
constructor and SAM bodies have not yet been independently executed.

Superclass readiness is an explicit embedding precondition. The unchanged
normal `ClassLoader.defineClass0` facade (UID41577) ensures ClassLoader4496
before entering the native service; its original initializer first ensures
Object4591 and blocks entry on failure. Source, COFF, PE and an actual captured
return address establish that path. The new image preserves both original
facade/initializer objects and the two original Class descriptors. This proves
the prerequisite for this normal startup path; the raw HCD export does not
promise to initialize an arbitrary cold superclass for another embedding.
Original Main initialization and the client window remain incomplete.
