# Source-bound InjectedInvoker domains

The original JDK `MethodHandleImpl.BindCaller` can request the same generated
`InjectedInvoker` Classfile for more than one caller. Its Classfile bytes are
not a complete class identity. The requested binary name, lookup Class,
defining loader, module, definition flags, initialization policy and ClassData
contract remain part of each definition domain. The existing ABI4/5 matcher
checks this complete tuple before reserving an identity; an earlier template
with matching bytes and a different domain must not prevent a later match.

The implementation keeps separate TypeIDs, Class mirrors, method entries and
definition state for those domains. It does not broaden a lookup guard or
reuse a previous Class because a Classfile digest matches. See
[the definition policies](HIDDEN_CLASS_POLICIES.md) for the native protocol and
[the original class-only StackWalker callback](STACK_WALK_CLASS_ONLY_V2.md)
for the preceding initialization step.

## Captured original request

The admitted 369-object image stopped at the HCD5 error store, after the
original StackWalker callback had returned normally. A separate owned,
bounded hardware observation captured this exact unsupported request:

| Source fact | Observed value |
| --- | --- |
| Classfile | 504 bytes; raw name `InjectedInvoker` |
| SHA-256 | `38c9b92c1b4eb97cf073fe244972c7c700043db0ef4413e25c95e39c4746958b` |
| Requested binary name | `org/apache/logging/log4j/util/ProviderUtil$$InjectedInvoker` |
| Canonical lookup TypeID | 52048, `org/apache/logging/log4j/util/ProviderUtil` |
| Registered loader / module | 2 / 44 |
| Flags / initialize | 3 / true |
| ClassData | Exactly the canonical lookup Class object |

The Classfile is byte-identical to template11's existing generated source.
Template11 belongs to the distinct `PropertiesUtil$Environment` lookup52041;
its eight identities and policy remain intact. The captured template scan
exhausted the existing 21 policies without reserving another identity.
This is a missing definition domain, rather than evidence that a new Java
bytecode operation is needed.

The observation validates normal Class/String headers, primitive byte-array
shape, the exact Classfile and name bytes, lookup canonicalization, and the
registered loader/module identities. The lookup Class's loader field is at
offset24 and its module field at offset16. Offset32 is ClassData and is not
used as a module field. The capture reads 1936 additional typed bytes, bounded
by a 16 KiB total limit; it follows no arbitrary object graph. The owned
process exits naturally with70, the selected hardware debug slot is restored,
and no program code, Context, Java object or metadata is patched.

The protection-domain argument is observed only as a nonnull opaque value.
The capture does not establish its type or compare it to a live shared-query
result. That comparison remains the existing assembly definition service's
responsibility before a bank lease or identity reservation.

## Source append and retained authority

The original `ProviderUtil` Class is re-read from the locked Log4j API2.22.1
archive. Its source SHA-256 is
`9be709b1fd7a2d7135145e33f6818a396294dafa5879e33766fb1cff8f3bf1fa`.
Its original loader/module, self nest host and existing protection-domain
recipe are checked against the actual parent graph. A capture view adds only
the raw loader-argument identity and opaque protection-domain provenance required by
the existing source API; removing those annotations reproduces the complete
original capture exactly. The loader argument is captured as a raw identity;
its Java object type is not followed or claimed.

Namespace allocation adds template21 and eight independent identities. The
original two static Java methods are translated for each identity with the
self-developed bytecode backend. There are no fields, constructor,
`<clinit>`, D0 cell or new static/failure root span. `initialize=true` retains
the original assembly class-initialization state machine's NoWork transition.
This does not mean initialization was observed merely because source or
assembly generation completed.

The eight new access rows alias lookup52048 and have no independent
protection-domain binding. The existing query first resolves that alias and
then uses the original bound host. The protection-domain factory retains its
70 domains and 37,856 binding rows. Root registration retains35 spans.

Extending the type capacity also requires actual assembly signature
canonicalization. The complete known consumers are 172 readonly ABI1 keys,
eight keys in each of templates7 and9, and one separate ABI2 normalization
record. They must be reprojected against the new type-sort pool and checked
as complete packets. Editing a capacity DWORD alone is not a canonicalizer
execution witness. The original Java Code, request shapes and declaration
identities remain source-bound.

## Verification boundary

The request capture and source append have independent checks. All36 new or
replaced component roles have complete actual/canonical COFF comparisons,
from72 assembler invocations. The Code review joins all16 original method
bodies,32 Frame/body procedures, unwind records and the retained Object-array
provider to their original sources. The metadata review preserves the old
native instructions, symbols, relocations and unwind, allowing only the
declared source-bound capacity operands in the three registrar services.

The admitted371-object image contains96 metadata roles,22 templates and176
reserved identities. It makes35 actual object replacements, including the
readonly constant-pool ROM, and adds the new Code and definition-data objects.
Type/method/field capacities are111991/536799/195119; RTYP has106105 rows.
The original entry, protection-domain factory, runtime DLL, StackWalker and
35 root spans remain. No graphics component is added and no linker override
or symbol alias is used. This incremental graph admission does not claim a
new full SourceV or independent complete-PE relink acceptance.

One natural initialization run exits70/kind20 with retained method47313/PC57.
System phase3 called and returned; Main initialization-completed, called and
returned flags are zero. Strict resource and input checks pass; cleanup flags
are7, cleanup error and final held-monitor count are zero. This retained
Context does not identify the first error writer or prove the new definition.

A separate bounded single-slot hardware observation now establishes the new
definition's actual completion. Record168 is state4/error0/sequence20 with
type111983, template21 and the exact source slot, canonical root and epoch.
Its complete SALC64 differs from the static source only in initialization
state2; initializer and failure-root pointers remain NULL. The normal Class4484
mirror has the expected160-byte allocation,116-byte payload and14 references.
Its module, loader and ClassData fields equal registered module44, loader2 and
the canonical lookup52048 Class. The new mirror differs from both lookup
hosts, the retained template11 mirror and all other occupied new roots.
The other seven new records remain zero. Bank state is2, users0, next20,
success20 and failure0.

The observation reads3072 additional bytes for this fixed eight-record domain
and1328 for at most16 validated Trace nodes. It restores the selected hardware
slot, exits naturally with70, and writes no program code, Context, Java object
or metadata. No Classfile, argument array, name, String or protection-domain
object graph is read in this observation. The successful NoWork state does
not represent a Java initializer body, and execution of the new invoke bodies
has not been independently established.

The later first kind20 write is again the HCD5 store at RVA149565699, with
after-IP149565701. These addresses are rebound from the actual new PE and
complete source/COFF functions. The original bounded stack records the next
request's length540, canonical lookup52048, initialize=true and an exhausted
22-template scan before any new bank lease or identity reservation. This
first observation does not read the next Classfile or name.

A second, separately admitted typed capture records the complete540-byte
`org/apache/logging/log4j/util/ProviderUtil$$Lambda` source, SHA-256
`2cd35222a6e5e0e61413b80935b2235e8376b428e47d68c249e67ca8f548e2eb`.
It implements `java/security/PrivilegedAction` with two private final reference
fields, Class and ClassLoader, a real15-byte private constructor and12-byte
`run()Object` method. Its original CP27 at PC8 calls
`ServiceLoader.load(Class,ClassLoader)ServiceLoader`. The request has flags7,
initialize=true and NULL ClassData. The lookup remains canonical52048 with
registered loader2/module44; the PD argument remains opaque and nonnull.

This capture reads1963 additional typed bytes within a16 KiB total budget,
including the Classfile in512+28 byte reads and the exact50-byte name. The
owned process exits naturally with70 and restores the single debug slot.
It does not repeat the callback or T21 record observation. Independent source
and input checks pass. The existing captured-reference-lambda source profile
accepts this field and SAM shape; its new namespace, metadata and original
constructor/run compilation are the next integration step. The second
capture does not establish that this new lambda has been defined or executed.

This work does not establish complete Minecraft startup, client graphics,
world creation, caller-sensitive invocation for all hosts, or unrestricted
dynamic class loading. Vulkan components are validated separately; this
initialization increment adds no graphics object to the game graph.

## Bounded batch preparation design

A source-only scan of the locked Log4j API archive selects203 current Classes
from207 Class entries using the original multi-release selection. Its four
`MethodHandles.lookup` sites identify three candidate hosts:51946
(`ThreadDumpMessage`),52041 and52048. The original Code and parameter flow for
51946's `initFactory` reaches the same caller-sensitive service-loading helper
chain. This identifies an additional source candidate; it does not prove that
this host has requested or successfully defined an invoker during execution.

The current captured-source entry still requires a real capture. A proposed
`source_predicted_injected_invoker_domain_v1` branch must have its own explicit
provenance. It must verify the fixed template generator and ClassValue source,
the finite original caller flow, and each host's original archive, Class,
loader/module, nest and existing protection-domain recipe. A predicted
ClassData contract must not be reported as an observed object alias, and a
source protection-domain recipe must not be reported as a live PD comparison.

The intended optimization is one finite namespace append and one projection
of the large metadata directories for that batch. All native policy2 guards
remain in force for each individual request, with separate Class identities.
No wildcard domain, speculative ID reservation or fabricated capture belongs
to this design. This batch entry remains under development.

## Captured domain after the mixed namespace tail

The current404-object original-entry image also requests an invoker for
`org/apache/logging/log4j/core/impl/ThreadContextDataInjector`, lookup51302.
One owned read-only hardware observation captured the complete request at the
source-qualified HCD6 error store. Its504-byte Classfile has the same digest
as the two earlier invokers, but the requested name and lookup Class differ.
The request retains loader2, module44, flags3, initialize=true and canonical
lookup ClassData. It is outside the existing23 approved template domains.
The process exits naturally with70; no guest code, Context or Java data is
modified by the observation.

The original host is re-read from the locked Log4j Core2.22.1 archive. It has
no NestHost attribute and keeps itself as the effective nest host. Its
source protection-domain recipe is51, independently qualified from that
archive. This is distinct from both the Mojang logging domain and the older
Log4j API host recipes. The observed nonnull ProtectionDomain object does not
establish equivalence with the runtime query; that guard remains required.

[The mixed-namespace reservation tool](../scripts/derived-injected-domain-source.py)
accounts for184 existing hidden identities and12 ordinary generated classes
together. Their complete type, method and field tails must be unique and
gap-free before appending a domain. Eight independent identities reserve
CID112011..112018 and16 methods, keeping all previous records and the field
capacity195146. The resulting type/method capacities are112019/536867;
the hidden bank has24 templates and192 slots. These reservations add no
field, initializer or static/failure root span. They grant no loaded or
initialized state.

[The reservation tests](../tests/derived_injected_domain_namespace_source.py)
pass the actual inputs and a fully rebound positive control, followed by18
semantic rejection cases. Those cases cover mixed-tail collisions and gaps,
method/field cursors, template source identity, duplicate domains, limits,
parent/view/PE relations and actual metadata owners. Each rejected package
has fresh digests and internally rebound references, and must fail with the
intended ValueError; stale artifact hashes are not accepted as test coverage.

The existing authored backend emits the16 original Java methods and preserves
their Code digests, PCs and full Object[] identity58257. Paired assembly of
the32 method entry/body procedures and the separate NoWork/Exact-site support
passes complete COFF comparison. Source support has29 cases, including20
rejections; independent inspection reproduces the complete support and both
small object pairs. This proves these components, not their execution in the
original entry.

The compiler Source epoch is the original Source manifest digest
`f967051ed958298db329b8041bef8f68cde7069c874ee1b0d72fb10bcc762ed5`.
It is shared with the retained Object[] proof and loader-resolution source.
The named registry's numeric epoch and the HCD bank's epoch/token serve
different contracts. Intake attempts using the registry number were rejected
and retained; the successful intake uses the manifest identity without
weakening the compiler or changing original Class/Code bytes.

The new406-object image replaces40 objects, adds the two independent Code
and definition objects, and retains364. The41 actual/canonical object pairs
use82 assembler invocations; the readonly ROM is a separate replacement.
The actual PE gate materializes all42 changed objects and four retained
owners, including Entry, and resolves the retained named relocation closure.
This is a46-object incremental check, not a fresh406-object materialization.
Entry keeps51 root spans; actual Class/name counts grow to112087/223754 and
their complete initial BSS ranges are zero.

The original entry exits naturally with70. Its final Context is kind7 at
UID43030/PC36, and a separate read-only observation captures the first kind7
write at afterwrite RVA149945661. At that point the archive completion count
is zero and lookup51302 has no mirror or committed definition. Consequently
this run does not demonstrate that the earlier HCD request was passed.
The general StackWalker service in that initial image compares against the
earlier type and method capacities. System123,
Signal, Reference, Wait, Parker, jimage, native memory ownership and
protection-domain checks pass. The original Entry correctly skips fatal abort
for kind7/held0, leaving its initialized abort status tail zero.

Main flags remain000. No full Minecraft client, world or Vulkan game frame is
established by this domain work. The delivery graphics route remains the
separate authored assembly Vulkan implementation.

The [subsequent StackWalker extension](stack-walk-general-mode0.md#hidden-invoker-namespace-extension)
now synchronizes those guards, the16 additional frame rows and the Trace token.
Its three-object replacement passes6 assembler invocations and10 complete PE
checks in the406-object image. The original entry again reaches the hidden-class
definition call, with282 archive completions and first kind20 at UID47313/PC57.
The remaining request still needs its own qualification; this does not by itself
prove that the ThreadContextDataInjector invoker was defined.

A subsequent full request capture identifies the current unsupported Class:
558 bytes, SHA256 `fa54f16b360214881745f5caa08702337b38d6970026807c4ab553d0a536ca54`,
named `org/apache/logging/log4j/core/impl/ThreadContextDataInjector$$Lambda`.
It implements `java/security/PrivilegedAction`, with a constructor taking
`Class` and `ClassLoader`, and an original `run()Object` method. The canonical
lookup remains51302, loader2/module44; flags are7, initialize=true and ClassData
is null. None of the24 admitted template Classfiles matches these bytes.
This is a captured reference-lambda request, distinct from the504-byte
InjectedInvoker. Its source qualification and translation remain pending.
The owned capture exits naturally with70, closes its input stage and modifies
no guest code, Java data or Context.

The captured-reference reservation now accepts the complete mixed ledger via
`scripts/derived-captured-mixed-namespace-source.py`. It revalidates the original
Class, host, interface and request, and requires the effective metadata owners
to belong exactly once to the actual parent image. The new domain reserves
eight Classes, sixteen methods and sixteen reference fields after the entire
192-hidden/12-ordinary tail. All earlier hidden and ordinary records remain
exact. The reservation adds no static or failure roots and grants no loaded or
initialized state.

`tests/derived_captured_mixed_namespace_source.py` passes both the actual and
fully rebound positive inputs and rejects26 semantic mutations. Its independent
checks include the two-reference layout, constructor/SAM frame flags, UTF16 name
increments, mixed identity collisions and gaps, owner substitution, altered
request flags and non-final or primitive captures. The source support renderer
also accepts any explicitly bound lookup host inside the original type capacity,
with matching compiler, domain and slot identities. The earlier captured domain
passes45 support cases, including six added lookup-domain rejection checks.

Receipts are `.boom/thread-context-privileged-action-v731-a/namespace-tests-root-b.json`
and `.boom/thread-context-privileged-action-v731-a/old-profile-support-root-b/verification.json`.
These checks cover reservation and support generation. Translation, machine
linking and actual original-entry execution for this new captured domain remain
pending.

### Captured-reference compilation and mixed runtime projection

The original558-byte `ThreadContextDataInjector$$Lambda` has now passed the
authored captured-reference backend. Eight independent definitions produce16
original Java methods, with32 ordinary entry/body exports. Both original Code
digests and every PC are retained. The original `Object` constructor and
CallerSensitive `ServiceLoader.load` entries belong to the current406-object
parent. The support generator passes45 cases for this domain.

`derived-class-runtime-source.py` accepts an explicit `prior_ordinary` catalogue
alongside the retained hidden definitions. It validates original Class bytes,
method Code, frame policy, field IDs and scalar/reference layouts in combined
identity order. Field ranges and names are reconstructed in that same order,
including hidden definitions appended after ordinary generated Classes. An
explicit effective member-table owner supplies captured dispatch projection.
The existing hidden-only call signature remains supported. The targeted test
passes18 semantic rejections and checks the legacy default against explicit
empty ordinary input. Existing void, member, captured-policy and sparse-bank
tests pass73 cases.

The current candidate has200 hidden identities,12 retained ordinary additions
and25 templates. Type/method/field capacities are112027/536883/195162, with106141
runtime rows. The shared API produces all19 runtime projections, including16
instance-field address callbacks, constructor invocation sites and interface
dispatch rows. Member projection adds eight NMTH and eight ready MHCT rows;
the eight real constructors use the separate constructor tables. BSPC, the
byte-array GET domain and the sparse HCD6 bank also replay their previous
complete sources before extending the domain.

The Code,19 runtime units, independent definition data, three member units and
three small units pass27 complete actual/canonical COFF comparisons. Their54
assembler invocations are followed by three additional registrar inverse
builds. The NIO, RAF and inflater registrars embed the increased type, field and
field-name capacities as immediate constants. Restoring just those explicit
EQU definitions reproduces each entire old COFF, including symbols and named
relocations. This establishes the reason for the expected instruction changes.

The component receipts are under `.boom/captured-reference-domain-v732-a`.
`Code-source-handoff.json`, `code-machine-a/verification.json`,
`runtime-machine-a/verification.json`, `members-machine-a/verification.json`,
`small-machine-a/verification.json` and `mixed-runtime-tests-a.json` describe
their respective scopes. At this component checkpoint the coupled tables,
complete signature normalization, CP ROM, archive epoch, StackWalker metadata
and full-image execution were pending. The following integration adds their
actual machine evidence.

### Complete image and original initialization exception

The same cohort now includes the coupled MHVR/UFST/UAIP tables, lexical/constant
pool support, readonly CP ROM and four archive/registry/Manifest data owners.
The real assembly canonicalizers complete204 ABI1 calls and one ABI2 call.
The captured constructor/SAM contain zero new Exact sites, so all188 existing
ABI1 consumers and the single ABI2 normalization consumer retain their complete
identity inventory. New MethodHandle declaration rows explicitly retain
unsupported status, while the constructor and Java interface paths use their
independent actual tables.

The shared StackWalker producer projects the new Trace into536883 dense frame
rows. Every old Row24 and UTF16 byte remains an exact prefix. Derived coverage
increases by16 and constructor coverage by8. Four service capacity comparisons
and the pool's actual Trace token are rebound. All44 actual/canonical component
pairs pass88 assembler invocations, plus the three registrar inverse builds.

The linked image contains408 objects, with43 replacements, two additions and363
retained parent objects. Its unchanged assembly runtime DLL is the original
verified input. The PE reader materializes all45 changed objects, plus the
retained entry, archive engine, query and native facade. Complete named
relocation closure, initial BSS, unwind and dynamically loaded Class/name root
counts pass for the actual image. Entry registration retains51 root spans.

The isolated original-entry run exits naturally with70 after1.375 seconds.
Strict resource and input checks pass, with cleanup flags7, native error0 and
zero held monitor acquisitions. Main initialization/call/return markers are
all zero. The final Context records UID507885, but that retained field alone
does not identify the original error writer.

A separate owned hardware-write observation captures the first kind20 inside
the assembly DLL's `boom_exception_init_failure`, at after-store RVA30963.
Context records UID41623/PC71 and a zero VM-plan pointer. A second bounded
read-only observation decodes the saved RAX object through the actual ready
RTYP map and heap block headers. It has original type4744,
`java/lang/UnsatisfiedLinkError`. Its original compact String message reports
`no management in system library path` followed by the project's isolated
server batch directory. The unbound EXVM branch explains the conversion from a
pending Java exception to kind20. The observations modify only owned debug
registers and leave Java objects, Context and executable bytes intact.

The next work must bind complete exception initialization semantics and handle
the actual management-library requirement. The ThreadContextDataInjector named
definition cell is still empty at the observed stop, so this run does not prove
that the newly compiled captured template was defined or executed. Full original
startup, the client window, world creation and game-integrated multicore work
remain unfinished.

Current receipts under `.boom/captured-reference-domain-v732-a` include
`image-a/verification.json`, `PE-a/verification.json`, `run-a/execution.json`,
`run-a/strict-reports.json`, `SignatureSource/canonical-a/verification.json`,
`stackwalk-source-a/handoff.json`, `capture-c/capture-scope.json` and
`capture-d/observation/register-RAX-managed-graph.json`.

### Source-batch initialization exception domain

`SCEX160/1` now provides an assembly class-initialization exception domain for
the ordinary source-batch object layouts. Context32 offset24 selects its
immutable 160-byte pool. The runtime dispatch checks its header and the assembly
callbacks check their identity, required pointers and reserved cells. The old
EXVM and absent-plan paths retain their behavior. SCEX is limited to class
initialization; it does not implement implicit VM exception materialization.

The source generator reads the locked original java.base classes and verifies
their complete method inventories, inheritance, normal type identities and all
six inherited Throwable fields. It binds original
`ExceptionInInitializerError.<init>(Throwable)` UID41808,
`NoClassDefFoundError.<init>()` UID42360 and synchronized
`Throwable.initCause(Throwable)` UID44412. The generated model records the
callback assembly digest and rejects a stale assembly body. This binding is
source evidence; it does not by itself prove that a Java constructor ran.

For a genuine pending Java Throwable, the assembly validates its live heap
block and runtime type. An Error retains its identity. A non-Error is wrapped
through the bound initializer-error constructor. A later access to a failed
class constructs a fresh missing-class error and initializes its cause from the
existing class root. Constructor exceptions must contain a valid Throwable;
diagnostic failures must have no pending object. Invalid combinations produce
the existing explicit verification diagnostic. Failed exception-factory classes
and allocation exhaustion remain explicit diagnostics rather than manufactured
Java exceptions. Existing raw diagnostic kinds are never made catchable here.

Fourteen source regressions and 23 native groups pass. The native suite uses
test-only assembly constructor substitutes, with synthetic types/layouts and
the actual runtime allocation, type lookup, exception dispatch and class
publication. It includes constructor failures, malformed pools, invalid
Throwables, failed factories, allocation exhaustion, legacy EXVM behavior and
256 callers on 16 OS threads sharing one initially uninitialized failing class.
Exactly one caller initializes that class; subsequent callers receive distinct
missing-class exceptions with the published cause. These are runtime concurrency
tests, not game-integrated multicore performance results or proof of original
constructor execution.

The runtime rebuild retains 88 of 89 objects and replaces only `unwind.obj`.
The entire previous object is reproduced from its original Source; the new
actual/canonical objects compare completely and both DLL placements pass
COFF-to-PE materialization. The executable binds SCEX after the clean
class-loading attach boundary and before the original Main helper. Removing
exactly that binding and its EXTERN declaration reproduces the entire prior
Entry Source. Worker contexts are not yet bound to SCEX.

The actual 409-object image retains 407 parent objects, replaces Entry and adds
the exception callback object. It preserves the namespace and 51 root spans.
Both changed objects and four retained objects are freshly materialized in the
actual PE, including JCLS root boundaries and the archive dependencies. Named
relocation closure, initial BSS and unwind checks pass. Original callback
declarations resolve to their retained normal Java method wrappers and bodies;
this run does not independently witness all three constructor/cause callbacks.

The isolated original-entry run exits naturally with 86 and diagnostic 45057,
UID290087/PC6, row69768. Main initialization/call/return changes from 000 to 110.
Actual PE argv decoding confirms the unchanged `--help` argument. No help text
or world startup is claimed. Strict input, root and resource checks pass with
cleanup flags7, native error0 and zero held monitor acquisitions.

The next original Source location is
`InternalLoggerFactory.useLog4J2LoggerFactory(String)`, whose PC6 invokes the
virtual `newInstance(String)` method. Its runtime dispatch still needs to be
qualified and completed. Management-library support, implicit VM exceptions,
worker propagation, original constructor execution coverage, full server/world
startup, the client Vulkan call graph and game-integrated multicore work remain
unfinished.

Current receipts under `.boom/normal-exception-initialization-v733-a` include
`components-b.json`, `source-tests-d/verification.json`,
`native-tests-c/verification.json`, `image-b/verification.json`,
`PE-b/verification.json`, `run-b/execution.json`, `run-b/strict-reports.json`,
`callback-owners-a.json` and `next-source-a.json`.

### Original Netty logger code and static root cohort

The old row69768 is an actual unselected-method diagnostic for original
`Log4J2LoggerFactory.newInstance(String)` UID290188. The virtual table already
selected that receiver and target correctly. The next cohort admits the
factory, Log4J2Logger and its two nested classes' available original Code, plus
their dependencies: 24 original methods, 61 complete compiler procedures and four
normal class states. Original numeric IDs and every previous source-selection
fact remain unchanged. All new procedures replay from the self-authored
bytecode backend's cached assembly and locked original Class/Code hashes.

`original-source-delta.py` now reads application Classes from the original
locked JAR. JDK Classes retain their system-image path. Both paths validate the
Class digest and major version, return their backing input identities and
reject generated/transformed origins. The previous reader incorrectly looked
for application Classes in the JDK image. Twelve source cases cover the actual
Netty/JDK split and malformed origins or archives. This is build-time tooling;
the game executes the generated assembly.

The metadata append adds four exact cached CLAS64 descriptors, nine original
static cells and eleven rooted cells:seven reference statics and four class
failure causes. The original contiguous ordinary root bank grows from 29319
to 29330 cells. Its counter is loaded dynamically by the unchanged Entry;
registration still uses 51 root spans. The four original initialization-map
rows now select their actual descriptors. Every new reference cell, scalar
exclusion, initializer address and cause-root pointer is verified in the actual
COFF/PE. Nine new dispatch constraints, five full tables and two original
handler tables are included. Six replaced diagnostic functions are removed;
the remaining catalogue rows and strings retain their identities.

The first complete image exposes a missing coupled update: the
immutable static Unsafe directory still binds 29319 root cells, while the
actual bank contains 29330. A read-only hardware watch captures kind7 in
`boom_unsafe_static_memory_external` before Main initialization. The original
guard is retained. The new `extend_bindings` source API reprojects a canonical
UFST model after a separately proved root append. It preserves every old
binding and root index, rejects shrink/replacement, and updates the source
identity. Ten source cases pass.

Nine added bindings are independently joined to the locked field index, actual
unbound Field64 bytes, writable static storage and root membership. The28269
old rows remain exact; the new sorted directory contains28278. The resulting
pool's root bound, actual counter and source digest agree in the final PE.
No runtime validation instruction is weakened or replaced.

The final graph contains410 objects:406 retained, three replaced and one added
relative to the prior409-object original-entry image. Four actual/canonical
COFF pairs pass. All four changed objects and five retained dependencies are
freshly materialized in the actual PE, including the unchanged Entry and JCLS.
Complete named relocation closure, BSS, unwind and both kinds of root bounds
pass. The assembly runtime DLL remains byte-identical to the prior image.

The isolated run exits naturally with70 and raw kind4. Main initialization,
call and return markers are110. The retained final fields record UID290188/PC0;
they do not identify the initial writer. A separate hardware watch captures
the first kind4 at DLL after-store RVA87889 in `boom_system_arraycopy`. Its
complete retained system COFF is materialized against that actual DLL. The
source argument is nonnull and the destination argument is NULL at the original
prologue checks. Context then records UID62024/PC1; this retained location is
not promoted to a caller trace. The eight-byte private primitive-shift constant
is placed through its actual internal Code relocation and checked in full.

Strict report/resource checks pass, with cleanup flags7, native error0 and no
held monitor acquisitions. The embedded argument remains`--help`, and no help
output, world startup or full game is claimed. The next work must trace the
NULL destination producer and complete the required normal-runtime behavior.
Original implicit exception coverage, automatic launcher integration, complete
client Vulkan execution and game-integrated multicore optimization remain
unfinished.

Current receipts under `.boom/netty-logger-original-code-v734-a` include
`source-b/verification.json`, `machine-b/verification.json`,
`UFST-source-b/verification.json`, `UFST-machine-b/verification.json`,
`image-b/verification.json`, `PE-b/verification.json`,
`PE-b/ordinary-roots.json`, `run-b/execution.json`, `run-b/strict-reports.json`,
`capture-b/static-Unsafe-Source.json` and `capture-c/null-arraycopy-source.json`.

## Reflection-array allocation with an exception domain

The NULL array producer had two obsolete Context32 checks. Both normal
`java.lang.reflect.Array` allocation facades and the RARP48/2 allocation service
returned NULL when Context32+24 was nonzero, without setting a diagnostic kind.
This slot now carries the caller's exception-domain pointer. The provider must
preserve it opaquely; it does not own or validate that domain.

The formal facade generator is `scripts/reflection-array-source.py`. It uses
the shared class-initialization, depth and shadow-frame adapter, retaining the
pending-exception guard. The assembly service removes only its obsolete domain
guard. Complete inverse Source comparison preserves every other instruction
and all current RARP type/capacity data. Heap bounds, exact canonical Class
identity, RTYP2/JCLS identity, dimension/rank limits and error checks remain.
Raw error kinds remain diagnostic evidence, not materialized Java Throwables.

`tests/reflection_array_context_native.py` executes the actual assembly heap,
canonical Class mirrors, RTYP2 index, typed-array allocator and shadow frames.
Its metadata is controlled, and the declaring Class is already initialized;
it does not execute original Java initializers. Twenty-one groups cover zero
and nonzero domains, both facades and native leaves, primitive/reference and
multidimensional allocation, a real nested shadow frame, pending failures,
invalid metadata and four concurrent callers. The latter make256 allocations
through one heap and trace pool, with distinct preserved Context/domain values.
Two separate old-source variants reproduce the clean-NULL failure at each
layer, while both still allocate with a zero domain.

The actual410-object original-entry graph replaces only the two array objects,
retaining408 objects, the namespace,51 root spans and the assembly runtime DLL.
Two complete actual/canonical COFF pairs pass. Both changed objects and five
retained dependencies are freshly materialized against the new PE, with full
named relocation closure, initial BSS and unwind checks. The current UFST
directory and29330 ordinary roots remain bound to their exact Source identity.

The isolated original-entry run exits naturally with86 and raw kind45057,
diagnostic row112718. Main initialization/call/return markers remain110,
cleanup flags are7, native error is0 and no monitors remain held. Strict
resource reports pass. The retained UID44172/PC57 belongs to the original
`Thread.getStackTrace`; the diagnostic thunk names original native UID43127,
`StackTraceElement.initStackTraceElements(StackTraceElement[],Object,int)`.
The locked JDK Class confirms that declaration has no Java Code. This is a new
native implementation requirement; another Java-body selection cannot supply
it. No stack trace is fabricated, and no successful help output or game startup
is claimed.

The Context audit also found remaining legacy domain-zero checks in Inflater
IDs/RW, Perf, RandomAccessFile IDs/IO and Windows NIO IDs/attributes/error
providers. Those paths require their own qualified replacements and regression
coverage; this change does not certify them. Automatic launcher integration,
full original implicit exceptions, client Vulkan execution and game-integrated
multicore optimization remain unfinished.

Current receipts are under `.boom/reflection-array-exception-domain-v735-a`:
`native-g/verification.json`, `machine-a/verification.json`,
`image-a/verification.json`, `PE-a/verification.json`, `run-a/execution.json`,
`run-a/strict-reports.json` and `next-original-c.json`. Historical receipts stay
bound to their historical images.

## Original StackTraceElement materialization

The original private static native UID43127 now has a normal traced assembly
facade and the handwritten `boom_stack_trace_elements_initialize` service.
The intact original Java `StackTraceElement.of(Object,int)` still allocates the
array and elements, and its original Java formatting pass still runs afterward.
No empty trace, host-created game object, Java-body substitute or JVM fallback
is used. The separate `initStackTraceElement(StackFrameInfo)` native remains
outside this implementation.

`scripts/stack-trace-elements-source.py` derives the native declaration,
original Class/ClassLoader name callbacks and physical field aliases from six
locked JDK Classes. It checks field widths, reference prefixes, bounds and
overlap. The runtime consumes the existing private NTHP long[] backtrace: its
magic, trace-pool identity, element count, actual heap membership and ordinary
STE[]/STE layouts are checked. Each stored method ID and BCI is joined to the
exact current Trace row and Code length before fields are written. Unknown
methods fail with a diagnostic; they do not acquire invented names or lines.
Context32+24 remains opaque, including across the original Java callbacks.

The immutable Method64 directory contains83,445 records:83,197 eligible visible
ordinary Java/native records plus248 visible methods from the current captured
Class ledger. Each ordinary record is reread from its original Class bytes;
captured records use their locked Classfile and explicit original ordinals.
Class names come from actual canonical Class mirrors via the original Java
`Class.getName`; loader names use the original base ClassLoader getter.
Module fields and descriptor-backed versions use their source-qualified
ordinary Java layouts. Method and source-file names use the existing assembly
String constructor and interning service. No persistent native root span is
added. This remains a fixed-image implementation with immutable loader/module
bindings; class redefinition, unloading and arbitrary native module-peer
mutation are not certified by it.

Method lookup is a bounded binary search in assembly. The producer deduplicates
UTF16 metadata, and the runtime preserves Java native/unknown line values-2/-1.
Line tables require special handling: OpenJDK returns the first exact BCI match,
and otherwise the last entry at the nearest lower BCI. Unsorted tables and
duplicate BCIs therefore cannot simply be collapsed to the last value. The
producer encodes the same results as sorted interval starts, introducing a
BCI+1 boundary where required. A generated-Class development JVM oracle checks
both cases independently, yielding20 for the exact match and22 between entries.
Its JVM is used only as an oracle and is absent from the game graph. The
reference rules are in the pinned OpenJDK21u
[method implementation](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/hotspot/share/oops/method.cpp#L864)
and [StackTraceElement materialization](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/hotspot/share/classfile/javaClasses.cpp#L2525).

This projection also exposed the original reader's rejection of Log4j's real
`META-INF/versions/9` Classes. `original-source-delta.py` now checks main-manifest
`Multi-Release: true`, continuations, unique entries and the highest eligible
version against the same locked JDK epoch. Version directories above that JDK
are excluded. A named manifest section cannot enable multi-release behavior.
The original archive and, when needed, JDK catalog remain explicit inputs.
No Class is read from an unrelated image or silently replaced by a base entry.

Validation includes21 source contract/line tests,12 multi-release tests, the12
existing real-archive checks and18 source-delta regressions. Sixteen native
groups use the actual assembly heap, canonical Class service, typed arrays,
String construction and interning, with controlled metadata and name callbacks.
They cover real field values, String identity, exact/in-between/native/unknown
lines, empty/null/mismatched arrays, invalid BCIs, missing methods, incoming
failures and callback failure. Four threads make128 calls with distinct
preserved Context/domain values. These component callbacks are not presented
as original Java execution. The live original-entry observation below provides
separate evidence for the actual original Java callbacks.

The final graph contains413 objects:409 retained, one diagnostic object replaced
and three added objects for the native facade, assembly service and frame ROM.
Only the real UID43127 diagnostic thunk is retired; all other diagnostic Source
is preserved by complete inverse comparison. Four actual/canonical COFF pairs
pass. All four changed objects and five retained dependencies are freshly
materialized against the actual PE, including named relocation closure, initial
BSS, unwind and dynamic root counts. The namespace,51 root spans,29330 ordinary
roots and existing assembly runtime DLL remain exact. The PE has65239 exports.

A read-only hardware execute watch stops at the Source-qualified common return
after the field-fill loop. In the owned original process, Context kind and
pending are zero, its exception-domain pointer is nonzero, and the completed
count equals the requested19 elements. All19 actual objects have the canonical
declaring Class and original method/file/line values. The first is
`java.lang.Thread.getStackTrace(Thread.java:2451)`; application Log4j frames have
their original method and file names. Observed java.base versions match the
installed locked JDK's module version. The observer changes only debug registers,
restores them after the capture and permits natural process termination. It
does not change game Code, Context or Java fields.

The undebugged isolated run exits naturally with86 at raw kind45057, row5644,
UID68322/PC9. Main markers remain110. The new stop is the original
`ConcurrentLinkedQueue$Node(Object)` call to signature-polymorphic
`VarHandle.set(Node,Object)` at CP13/opcode182. Strict resource reports pass,
with cleanup7, native error0 and no held monitors. Original SLF4J messages now
reach stderr; they do not certify provider discovery or logging completeness.
There is still no successful help output, world or full game startup.

Error cases in this service currently retain raw diagnostic kinds; they do not
establish complete original typed-Throwable behavior. The inherited128-frame
capture bound, explicit/quiescent GC, launcher integration, complete client
Vulkan execution and game-integrated multicore optimization remain unfinished.
The frame directory and field aliases must be rebuilt with any future Code,
layout or namespace change; adding modules or transformed Classes must not
reuse this fixed image's metadata unqualified.

Current receipts are under `.boom/stack-trace-elements-v736-a`:
`source-c/verification.json`, `machine-a/verification.json`,
`native-c/verification.json`, `line-reference-a/verification.json`,
`module-reference.json`, `archive-tests-a/verification.json`,
`image-a/verification.json`, `PE-a/verification.json`, `run-a/execution.json`,
`run-a/strict-reports.json`, `capture-a/verification.json` and
`next-original.json`. Source/COFF/PE verification does not imply that every
directory record or every original game path has executed.

## Original reference-instance VarHandle access

The original `ConcurrentLinkedQueue$Node(Object)` no longer stops at its
signature-polymorphic `VarHandle.set(Node,Object)` call. A handwritten assembly
dispatcher now supplies25 still-unprovided original CP sites for eight modes:
`get`, `set`, `getVolatile`, `setVolatile`, `getAcquire`, `setRelease`,
`getOpaque` and `setOpaque`. Its12 dispatch rows select four original getters
for each of the normal read-only/read-write reference-instance families, and
four original setters for the read/write family. Existing reference CAS,
primitive comparison and byte-array view providers remain separate.

`scripts/varhandle-reference-access-source.py` rereads the original native
signature-polymorphic declarations and their actual annotation. Operations come
from the original `AccessMode` enum constructor Code, including ordinal and
GET/SET access type. Every shared CP and selected Code occurrence retains its
original Class, Code and generated body digest. Receiver, argument and return
coordinates resolve through the existing loader/type domain. Primitive
conversions, static fields and indexed handles do not enter this new family.

Inherited `exact`, `receiverType` and `fieldType` fields are joined independently
to their original declaration, physical layout, UFMP row and FMAP receiver row
for both runtime families. The dispatcher checks heap membership, normal object
layout, the selected site and family shape. It leaves Context32+24 opaque.
Exact invocation compares the source coordinates to represented canonical
Class identities. Nonexact reference arguments pass unchanged to the original
Java implementation, which retains its Class casts and receiver checks.
Reference results additionally use the real assembly runtime cast; nonexact
void reads perform the original read and discard its value. Exact void reads
take the WrongMethodTypeException path instead.

The immutable VRAP160/1 pool has its own magic, Site32 and Dispatch64 records.
Sites use a tail jump into the dispatcher and add no invented Java frame.
Pool fields bind the current heap cell, RTYP2, JCLS, original control-field
address functions and selected original Java mode methods. Each mode calls its
intact original static Java implementation compiled by the self backend.
Original Unsafe wrapper dependencies are recursively checked down to a
selected native terminal:

| Modes | Original Java methods | Existing Unsafe terminal |
| --- | --- | --- |
| get | 49095 | getReference, operation9 |
| set | 49106 | putReference, operation25 |
| getVolatile, getAcquire, getOpaque | 49096,49098,49097 | getReferenceVolatile, operation41 |
| setVolatile, setRelease, setOpaque | 49107,49109,49108 | putReferenceVolatile, operation57 |

Acquire/release/opaque retain the original selected JDK wrappers. The existing
Unsafe assembly implementation uses conservative volatile barriers and atomic
stores for these terminal paths. This change does not weaken those operations
or introduce a new memory-order optimization. The access-mode contract is
described in the official
[JDK21 VarHandle documentation](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/lang/invoke/VarHandle.html).

WrongMethodTypeException binds the selected original no-argument constructor
and normal typed-throw protocol; its detailed JDK message is not reproduced.
Unsupported families, read-only writes and several implicit failures still
produce explicit diagnostic kinds. They do not establish complete original
typed exceptions or all VarHandle behavior. No new persistent root span,
native resource or lock is introduced; the existing explicit/quiescent GC
limit remains.

Eight source-test groups reread all25 sites, all12 original targets, both
family layouts and the complete emitted assembly pair. They also exercise
reference/array/void descriptors, exclude already-provided sites and reject
eight changed-Class, annotation, enum, selected-Code/body or field-binding
inputs. Twenty-one native groups use the real assembly heap, canonical Class,
runtime cast and typed-throw services, with controlled mode/constructor
callbacks. They cover exact/nonexact mode round trips, null references,
reference-return adaptation, void reads, typed signature errors, incoming
failures and opaque Context preservation. Four threads make4096 calls with
distinct receivers and Context domains. These fixtures are not original Java
memory-order or game performance acceptance.

The complete image has415 objects:412 retained, one diagnostic object replaced,
and two new routing/runtime objects. Exact Source inverse comparison proves
that only the25 admitted diagnostic thunks were retired. Three actual/canonical
COFF pairs pass. The three changed objects and five retained dependencies are
freshly materialized against the actual PE, including named relocation closure,
initial BSS and unwind. The namespace,51 root spans,29330 ordinary roots and
runtime DLL remain exact. The PE has65267 exports.

A read-only hardware execute watch observes the actual dispatcher's return in
an owned original-entry process. Its original Node CP13 site selects the intact
original setter UID49106. The actual nonnull argument equals Node.item, the
return value is zero, Context kind/pending are zero, and UID68322/PC9 and the
nonzero exception domain remain preserved. Only debug registers are changed;
they are restored and the process terminates naturally. This proves this
original constructor path, not live execution of all eight modes.

The separate undebugged isolated run exits naturally with86 at kind45057,
diagnostic row2932. Strict resource checks pass with cleanup7, native error0
and no held monitors. Main initialization/call/return markers remain110.
The retained Context UID175260/PC127 belongs to `ab.<clinit>` assigning
`CommandSyntaxException.ENABLE_COMMAND_STACK_TRACES`; the actual diagnostic is
in that initialization dependency: original `BuiltInExceptions.<clinit>`,
UID218719, BCI4, CP57/opcode186. Its real LambdaMetafactory bootstrap targets
`lambda$static$0(Object,Object):Message`. The Context caller and actual failing
diagnostic method are recorded separately. No successful help output, world,
client Vulkan path, full game startup or game-integrated multicore speedup is
claimed. The automatic launcher startup chain remains incomplete.

Current receipts are under `.boom/varhandle-reference-access-v737-a`:
`source-c/verification.json`, `source-tests-a/verification.json`,
`machine-b/verification.json`, `native-d/verification.json`,
`image-b/verification.json`, `PE-a/verification.json`, `run-a/execution.json`,
`run-a/strict-reports.json`, `completion-location.json`,
`capture-a/verification.json` and `next-original-b.json`.

## Brigadier original Code and static Lambda preparation

The stopped original `BuiltInExceptions.<clinit>` contains17 standard static
LambdaMetafactory sites. Eight have a two-reference `Message` SAM; nine use
`Function.apply(Object):Object` with a `Message` implementation result. All17
capture no values. Original CP57 targets private static
`lambda$static$0(Object,Object):Message`. The complete initializer cohort is
qualified from the real bootstrap constants and original Class Code.

The eligibility guard initially rejected all17 targets because their business
method bodies had not been selected. The original dependency selector now
selects those methods, the two dynamic exception factories' public create
paths, the required CommandSyntaxException constructors, and LiteralMessage
accessors. The final addition is25 original methods and57 original compiler
procedures. Each Class, member, Code and cached self-backend procedure is
independently rechecked. No original Java method is replaced by a handwritten
business implementation, host callback or JVM execution.

The original factory paths require actual interface dispatch data as well as
Code. The new cached tables and constraints are appended to the current
selected-dispatch owner. All old procedures remain exact, including its inline
class-initialization procedure and local label; those local definitions are
excluded from data-only import inference. Five newly supplied diagnostics are
retired by whole-Source inverse comparison. A complete link exposed the
otherwise unselected `LiteralMessage.getString`; both original accessors were
then selected rather than supplying an invented return value.

All25 newly selected visible methods are added to the original stack-trace ROM,
bringing it from83,445 to83,470 records. Their original method names, Code
lengths and line tables are qualified against the actual retained Trace rows;
every previous frame record remains exact. This avoids leaving valid new
original method IDs absent from StackTraceElement materialization.

The resulting original-code image has416 objects:412 retained, three replaced
and one added. Four actual/canonical COFF pairs cover original Code, selected
metadata, diagnostics and frame ROM. The already completed metadata pair is
reused only after whole Source byte equality. The four changed objects and
five retained dependencies are freshly materialized against the actual PE,
including named relocation closure, BSS and unwind. The old namespace,
51 root spans,29330 ordinary roots and assembly runtime DLL remain exact.
Only one new physical Code anchor is exported; the PE has65268 exports.

The undebugged isolated run still exits naturally with86 at kind45057, row2932.
Strict reports pass with cleanup7, native error0 and no held monitors. Main
markers remain110. These original bodies and dispatch capabilities are now
available, but the actual startup stop remains the separate missing Lambda
factory at CP57. This run does not certify execution of every new method.

The new pure `normal-lambda-static-batch-source.py` API proposes records at an
explicit current namespace tail. It reuses the existing original static
contract, Class writer, record projection and assembly backend. It verifies
selected original constructor/implementation bodies and the original bootstrap
Class's initialization eligibility. Supplied host mirrors must equal locked
original loader/module metadata. Requests are sorted deterministically, and
duplicate sites, existing factories and invalid identities are rejected.
This is a source library, not the completed automatic launcher pipeline.

The candidate batch has17 generated Classes,51 generated methods and no capture
fields. Their proposed capacities are112044 types,536934 methods and195162
fields. The existing1870-Class prefix,200 captured hidden definitions,
25 templates and12 later ordinary Classes remain intact. All17 original
implementation targets are retained; the generated SAMs still invoke their
original normal Java envelopes in assembly. Reference casts and PCs follow the
actual generated Code, including the reference result conversion for Function.

Failure cells are emitted in one separate zeroed assembly bank, with17 exact
PUBLIC cell aliases. The code module imports those canonical names and
introduces no second storage definition. Complete Source inverses prove that
only the old backend's failure-cell declarations were removed; all emitted
backend procedures remain unchanged. Both the generated Code and bank have
actual/canonical COFF equality. They remain candidate objects outside the
416-object original-code image.

`provider-native-roots.verify_object` accepts an explicit optional alias list.
Each alias must match a unique real PUBLIC data symbol, original bank section,
cell offset, Source EQU and PUBLIC declaration. The bank still requires aligned
complete writable zero storage without relocations or unqualified labels.
Default callers retain the previous rejection of foreign labels. Eleven
negative cases cover missing qualification, omitted/duplicate aliases, wrong
offsets or Source, bool offsets, unknown spans, and changed COFF offset,
section or storage. The real17-cell bank and all aliases pass.

The ordinary-batch runtime producer is updated for the current mixed-ledger
projector interface. It passes complete prior occupancy, preserves retained
scalar capture metadata through the existing mixed reader, and consumes an
explicit current member owner when supplied. New-batch eligibility remains
reference-only. Fifteen controlled regressions include a stale parent metadata
reference that must not override supplied current owners. Five original-input
test groups additionally re-read all17 contracts, independently decode all51
generated methods, compare both complete compiled assembly modules, check
determinism and reject eight invalid source/identity/storage inputs.

All19 proposed runtime metadata roles have complete Source inverses and
unchanged old procedure text. Their38 assembler runs and19 complete COFF pairs
pass. Three registrar EQU capacity operands are intentionally reassembled; no
unchanged-old-machine-byte claim is made for those guards. This candidate
namespace plans52 root spans with one17-cell failure span; those are proposed
dimensions, not the actual416-image namespace or root registration.

Remaining work for this batch includes member catalogues, coupled MethodHandle
and signature data, constant-pool ROM, definition-bank global bounds, StackWalker
metadata/guards, actual root-consumer wiring, full linking/materialization and
an original-entry execution through the new factories. No candidate-only check
establishes completion of that work. Help output, a world, client Vulkan
execution, a playable original game, automatic launcher startup and game-side
multicore performance remain unproven.

Current receipts are under `.boom/brigadier-lambda-v738-a`:
`original-code-c/verification.json`, `original-machine-b/verification.json`,
`original-frame-machine-b/verification.json`, `original-image-b/verification.json`,
`original-PE-a/verification.json`, `original-run-a/execution.json`,
`original-run-a/strict-reports.json`, `context-b/handoff.json`,
`source-c/verification.json`, `source-tests-a/verification.json`,
`root-tests-a/verification.json`, `runtime-source-a/verification.json`,
`runtime-machine-a/verification.json` and `batch-regression-b.log`.

## Brigadier static Lambda full image integration

The17 pending zero-capture Classes now enter the actual assembly image. The
canonical namespace binds the exact416-object parent rather than its Source
view. Types112027..112043 and methods536883..536933 are appended without
changing old identities, fields,200 captured hidden definitions or25 templates.
The new capacities are112044 types,536934 methods and195162 fields.

`normal-lambda-batch-members-source.py` derives the member catalogues from
independently decoded generated Classes and the actual current host tables.
All51 declarations retain their real slots; the17 constructors continue to use
the separate constructor provider, while34 factory/SAM methods enter NMTH and
MHCT. ClassRows64 retains the actual lookup host's effective nest. The locked
JDK factory bytecode independently proves the NESTMATE/STRONG options, matching
the [original OpenJDK factory](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/java.base/share/classes/java/lang/invoke/InnerClassLambdaMetafactory.java).
No nesting attributes or CallerSensitive authority are invented. Missing or
non-hex factory identities, weak definitions, captures, stale frontiers,
changed Code and missing descriptor bindings are rejected. Five replay groups,
ten rejected inputs and23 existing member regressions pass.

The19 runtime metadata pairs replay byte-for-byte against the canonical
namespace. Another20 paired owners cover members, lexical information,
signature/type capacities, the unchanged HCD occupancy with its new global
bound, coupled MethodHandle/static-memory/allocation directories, constant-pool
service and the four same-epoch archive/registry/definition/Manifest datasets.
All204 ABI1 and one ABI2 signature packets are obtained from the existing real
assembly canonicalizers. No new signature-polymorphic call is fabricated for
these generated bodies. The complete CP ROM preserves every old entry and raw
byte while adding the17 generated pools.

StackWalker adds51 real rows and17 constructor flags, preserving the entire old
packed-row and UTF16 prefixes. Three paired objects update its service guards,
metadata and pool. All new frames carry the existing hidden flag, so the
83,470 visible StackTraceElement records and their actual object remain exact.
The current Unsafe static directory retains28278 rows and29330 ordinary roots.

The actual Entry adds one physically qualified17-cell failure bank after all41
old selected spans. The formal whole root consumer now covers52 total spans,
42 selected spans and50061 selected cells, using FRAME888. Its old snapshot
first regenerates exactly; every other Entry procedure, including the original
Main call and resource lifecycle, remains unchanged. All17 PUBLIC cell aliases
retain their proven bank offsets. Only the fulfilled17 factory diagnostics are
retired; all other diagnostic procedures remain exact. Entry and diagnostics
have two complete actual/canonical pairs. No replacement Main, JVM fallback or
OpenGL path is introduced.

The linked image has418 objects:371 retained,45 replaced and two added, with
65270 PE exports. All47 changed objects and three retained observer dependencies
are freshly materialized against the real PE, including complete Source-bound
bytes, relocations, initial BSS, unwind and retained named-target closure. The
image has no writable executable section. The assembly runtime DLL remains
unchanged. Component assembly totals are40 new component runs, six StackWalker
runs and four Entry/diagnostic runs; the already verified19 runtime and two
Code/storage pairs are reused after the Source binding checks.

The undebugged original-entry run exits naturally with86 after approximately
1.05 seconds of execution. Strict reports pass: cleanup7, native error0 and no
held monitors. The previous BuiltInExceptions CP57/row2932 stop is passed. The
next actual diagnostic is row3757: original obfuscated class `en`, `<clinit>`,
UID267490, CP197, `invokedynamic` at BCI4. This is another original
Dynamic2CommandExceptionType.Function factory; the diagnostic's last186 value
is the opcode, not a bytecode PC. Retained caller context is UID175260/PC130.
No claim is made that every new SAM has independently executed.

Main markers remain110: initialization and invocation have occurred, but the
method has not completed. Help output, a world, original client Vulkan draws,
a playable game, complete launcher startup and game-side multicore performance
remain unfinished. Existing concurrent component tests do not establish game
performance or complete startup. No account/session test is performed.

Current receipts are under `.boom/brigadier-lambda-integration-v739-a`:
`namespace-a/verification.json`, `runtime-replay-a/verification.json`,
`members-source-b/verification.json`, `member-tests-b/verification.json`,
`member-regression-a.log`, `components-machine-a/verification.json`,
`stackwalk-machine-a/verification.json`, `support-machine-a/verification.json`,
`cp-source-a/verification.json`, `image-a/verification.json`,
`PE-a/verification.json`, `run-a/execution.json`, `run-a/strict-reports.json`,
`context-source-c/handoff.json` and `next-frontier-b.json`.

## Original game exception Lambda integration

The next17 factories belong to the original game class `en`, not to generated
business replacements. Its original implementation methods267473..267489 are
selected through the bytecode-to-assembly compiler and independently replayed
against the locked server Class. The delta contains17 original methods and34
compiler procedures, with no new Class state, dispatch/handler/concat data,
native implementation or unresolved diagnostic. Existing original methods,
selected metadata and source identities remain exact.

The generated batch uses types112044..112060, methods536934..536984 and no new
fields. Capacities become112061 types,536985 methods and195162 fields, with
106175 runtime rows. All old ordinary and captured definitions remain intact.
Original member descriptors, actual loader/module identity, lookup-host nest
and constructor slots remain independently checked. Seventeen original visible
frames extend the StackTraceElement directory from83470 to83487; the51 new
generated Trace frames retain their hidden flags. The old frame facts and
StackWalker row/string prefixes remain exact.

The full assembly graph binds all19 runtime roles,20 member/signature/archive
and capacity owners, three StackWalker owners, Entry, diagnostics, three
original/generated-Code/storage owners and the original-frame ROM. These48
actual/canonical pairs account for96 assembler runs. The CP ROM is independently
replayed and extended as a read-only COFF object. The original static-memory
directory keeps28278 rows and29330 ordinary roots; its new capacity receipt
binds the actual current object and Source model.

The17 failure aliases retain their physically checked offsets in a separate
zeroed136-byte bank. Entry consumes53 total root spans,43 selected spans and
50078 selected cells through the formal FRAME904 snapshot. All previous root
spans, the original Main call, other Entry procedures and resource lifecycle
remain exact. Only the17 fulfilled factory diagnostics are retired.

The resulting image has421 objects:372 retained,46 replaced and three added.
All49 changed objects and three retained observer dependencies are freshly
materialized against its actual PE, including complete bytes, relocations,
initial BSS, unwind and retained named-target closure. There are no writable
executable sections. This batch adds no PE exports: existing exports and the
source-bound relocation closure suffice to locate the new Code and bank.
The bank's runtime check uses its fully materialized COFF definition rather
than demanding another exported anchor. The65270-export inventory and assembly
runtime DLL remain unchanged.

The undebugged original-entry run naturally exits86, passes the previous
en CP197/row3757 stop and reaches row2962. Independent original Class decoding
identifies `com/mojang/serialization/Decoder.unit`, UID221799, CP83,
`invokedynamic` at BCI1. The factory captures one Object reference and returns
a Supplier. It is separate work from this completed zero-capture batch.
Strict reports pass with cleanup7, native error0, no held monitors and unchanged
Main markers110. No per-SAM execution claim is inferred from these reports.

`normal-lambda-method-source.py` adds a formal build interface for discovering
the whole supported Lambda cohort from one original method and a real trigger
CP. It checks the original Source domain and retained prefix, exact method,
Code digest and instruction PC, existing factory contracts and original
implementation identities. It delegates every LambdaMetafactory site to the
existing backend contract and never catches an unsupported site to skip it.
Other invokedynamic bootstrap operations remain explicit separate records.
It returns deterministic pending requests and implementation method requests,
without allocating IDs, selecting dependencies, modifying the namespace,
emitting Code or executing Java. It also accepts reference captures supported
by that contract; zero-capture metadata integration remains separately scoped.

The discovery tests replay both actual17-site initializers, prove that their
requests/contracts match the compiled batches, and identify the real captured
Decoder method at BCI1. Fourteen rejected inputs cover invalid identities,
boolean CP/IDs, CPs outside the observed method, method-scoped scanning, already
provided triggers and changed retained original Code. Existing source-batch
tests pass five groups/eight rejections; root qualification passes eleven
rejections, member replay passes five groups/ten rejections, and the23 member
plus15 mixed-namespace regressions pass. Discovery is a build library, not
evidence that the full automatic launcher pipeline has completed.

Main has still not returned. Help output, a world, original client Vulkan
rendering, complete launcher startup, full original game execution and
game-side multicore/GPU/memory performance remain unfinished. No account or
session test is performed.

Current receipts are under `.boom/game-exceptions-lambda-v740-a`:
`original-code-a/verification.json`, `source-a/verification.json`,
`runtime-machine-a/verification.json`, `components-machine-a/verification.json`,
`stackwalk-machine-a/verification.json`, `support-machine-a/verification.json`,
`code-machine-a/verification.json`, `frame-machine-a/verification.json`,
`image-a/verification.json`, `PE-a/verification.json`, `run-a/execution.json`,
`run-a/strict-reports.json`, `source-tests-a/verification.json`,
`root-tests-a/verification.json`, `member-tests-a/verification.json`,
`discovery-tests-a/verification.json`, `member-regression-a.log`,
`batch-regression-a.log` and `next-frontier-a.json`.

## Decoder reference capture integration

The observed `Decoder.unit(Object)` CP83 factory is now admitted through the
formal method-discovery API. Its original method221802 is translated and
independently replayed as two compiler procedures. This original implementation
returns its Object argument; no replacement business method is supplied.
The source delta introduces no original Class state, dispatch/handler/concat
data or unresolved native dependency.

One generated Class uses type112061, methods536985..536987 and reference
field195162. New capacities are112062 types,536988 methods and195163 fields,
with106176 runtime rows. The payload has one8-byte reference at offset0 and a
one-reference GC prefix. Its real private/final/synthetic `c0` field, constructor
assignment, factory argument and Supplier invocation are independently decoded
from generated Class bytes. The original Java implementation remains the SAM
target. The actual source invoke PC is4, after the capture field load.

The member producer now has an explicit `reference_captures=True` mode. It
accepts the existing original static-reference rule and validates exact field
declaration order, width, offset, reference prefix, type binding and contiguous
field-ID tail. The constructor retains its real slot and the separate
constructor provider; only factory/SAM declarations enter NMTH and MHCT.
Effective nest and loader/package metadata still come from the actual lookup
host, including this interface host. Existing zero-capture callers keep their
previous Source output. Five captured-member groups and ten rejected cases
cover opt-in, policy type, primitive captures, payload/GC/reference mismatches,
field bounds/boolean IDs, stale capacity and changed constructor Code. The
previous zero-capture replay and its ten refusals also pass.

All19 runtime roles bind the additional field and Type/method dimensions. The
coupled static-memory directory updates its field capacity while preserving
28278 original rows and29330 ordinary roots. The20 member/signature/archive and
capacity owners, three StackWalker owners and both Entry/diagnostic owners are
fully rebuilt. The current complete signature inventory still uses204 ABI1
and one ABI2 calls to the real assembly canonicalizers. The CP ROM extends its
old directory, entries and bytes with this one real generated pool; archive,
registry, definition and Manifest data share their new Source epoch.

The one-cell zeroed failure bank has one physically qualified PUBLIC alias.
Entry consumes54 total root spans,44 selected spans and50079 selected cells
through the formal FRAME920 snapshot. All previous spans, other Entry procedures,
the original Main call and resource lifecycle remain exact. Only the fulfilled
Decoder CP83 diagnostic is retired. The original method adds one visible
StackTraceElement record, bringing that directory to83488; three generated
hidden frames and one constructor flag extend StackWalker without changing
any previous packed row or UTF16 byte.

The resulting image has424 objects:375 retained,46 replaced and three added.
Its48 actual/canonical pairs account for96 assembler runs; the read-only CP ROM
is checked separately. All49 changed objects and three retained observer
dependencies are freshly materialized against the actual PE, including complete
bytes, relocations, initial BSS, unwind and retained named-target closure. The
image has no writable executable section. No PE exports are added, so the
65270-export inventory and assembly runtime DLL remain unchanged.

The undebugged original-entry run naturally exits86 after passing row2962.
Strict reports pass with cleanup7, native error0, no held monitors and Main110.
The new stop is row2964, independently identified from the locked original
Class as `com/mojang/serialization/MapCodec.of`, UID222314, CP18 at BCI4. It
captures a MapEncoder and a MapDecoder into another Supplier. That separate
request and the rest of original startup remain unfinished.

A separate owned-process hardware execute observation stops on the fully
Source/COFF/PE-qualified factory epilogue. It reads the unchanged original
argument vector and the newly allocated object before stack unwind. The actual
Object argument is nonzero, the returned object has type112061, payload8 and
reference prefix1, and its field equals that original argument exactly. The
original Context is clean. Only owned hardware debug registers are changed;
no Java memory, Context, code or return value is written. The observed process
continues to natural exit and closes. This proves real capture construction,
without claiming that the Supplier SAM or moving GC has executed in that run.

The static-batch source test now derives counts from the actual request list
and uses a duplicate record for its collision case, so it checks both this
one-site capture and the previous17-site batch. Both pass five groups/eight
refusals. The physical alias tests pass eleven refusals for the real one-cell
bank. The23 member and15 mixed-namespace regressions also pass. Original method
discovery and all compilation remain build work; the game image executes the
assembly backends and original translated methods.

Main has not returned. Help output, a world, original client Vulkan rendering,
complete automatic launcher startup and game-side multicore/GPU/memory benefits
remain unproven. No account/session test is performed.

Current receipts are under `.boom/decoder-captured-lambda-v741-a`:
`original-code-a/verification.json`, `source-a/verification.json`,
`runtime-machine-a/verification.json`, `components-machine-a/verification.json`,
`stackwalk-machine-a/verification.json`, `support-machine-a/verification.json`,
`code-machine-a/verification.json`, `frame-machine-a/verification.json`,
`image-a/verification.json`, `PE-a/verification.json`, `run-a/execution.json`,
`run-a/strict-reports.json`, `capture-a/verification.json`,
`capture-a/observation/capture.json`, `source-tests-a/verification.json`,
`batch-source-regression-a/verification.json`, `root-tests-a/verification.json`,
`member-tests-a/verification.json`, `zero-capture-regression-a/verification.json`,
`member-regression-a.log`, `batch-regression-a.log` and `next-frontier-a.json`.

## MapCodec double reference capture integration

The observed `MapCodec.of(MapEncoder,MapDecoder)` CP18 factory now enters the
actual assembly graph. Formal method discovery qualifies its original BCI4
instruction and original implementation222342. The compiler delta introduces
one original method, its normal envelope/body and one original concat thunk,
with no new original Class state or unresolved native dependency.

Generated type112062 has methods536988..536990 and fields195163..195164.
Its two private/final/synthetic references retain declaration and argument
order: MapEncoder at offset0, MapDecoder at offset8. The payload is16 bytes and
the GC reference prefix is2. New capacities are112063 types,536991 methods and
195165 fields, with106177 runtime rows. The original Supplier's instantiated
return is String. Its generated SAM invokes the original implementation at
BCI8, after both capture loads. The real constructor slot, two NMTH/MHCT
targets, lookup-host nest, loader and module remain checked.

The original implementation contains another invokedynamic operation, CP177,
using StringConcatFactory.makeConcatWithConstants. Its original recipe
constructs `MapCodec[` followed by the encoder, a space, the decoder and `]`.
Both references use the actual original String.valueOf(Object) conversion.
The original compiled thunk is retained with a separate read-only data module.
No replacement formatting body is supplied.

The new `original-concat-data-source.py` build interface re-reads the original
Class/CP, method Code and instruction locations. It checks every original
caller and the selected caller's full class/name/descriptor/Code/source
identity, original bootstrap and conversion declarations, ABI/String layout,
recipe order and the complete cached assembly data. Pool exports and imports
are inferred from that qualified read-only Source. It emits data without
emitting executable Code or introducing writable roots. Three source groups
and eleven rejected cases cover unqualified deltas, absent sites, original
Class/caller/descriptor mismatches, boolean data-unit indices, changed
bootstrap constants, argument/conversion order and cached-data digests.

All19 runtime roles and20 member/signature/archive/capacity owners are rebuilt
for the new namespace. Three StackWalker and two Entry/diagnostic owners,
three original/generated-Code/storage owners, one original-frame ROM and one
concat-data owner complete49 actual/canonical pairs and98 assembler runs.
The CP ROM is independently extended and replayed. Original static-memory
rows28278 and ordinary roots29330 remain exact. The current signature inventory
still obtains204 ABI1 and one ABI2 packets from the real assembly canonicalizers.
The visible StackTraceElement directory grows to83489 original records;
three generated frames retain their hidden flags.

Entry's formal FRAME936 snapshot consumes55 total root spans,45 selected spans
and50080 selected cells. The new one-cell failure bank and PUBLIC alias are
physically qualified. Previous root spans, other Entry procedures, original
Main call and resource lifecycle remain exact. Only the fulfilled MapCodec CP18
factory diagnostic is retired.

The428-object image retains378 parent objects, replaces46 and adds four. All50
changed objects plus three retained observer dependencies are freshly
materialized against its actual PE, including complete Source-bound bytes,
relocations, initial BSS, unwind and retained named-target closure. There is
no writable executable section and no new PE export; the65270-export inventory
and assembly runtime DLL remain exact.

The undebugged original-entry run exits naturally with86 after passing the old
row2964. Strict reports pass with cleanup7, native error0, no held monitors and
Main110. The next stop is row2398: original obfuscated class `axw`, method `a`,
UID184290, CP143 at BCI4. That factory captures DynamicOps into a Function;
its full execution remains separate work.

A separate owned-process hardware execute observation reads the actual factory
completion before stack unwind. Both original arguments are nonzero and
distinct, both fields equal their respective arguments in original order,
and the returned object has type112062, payload16 and reference prefix2.
Context is clean. The observer changes only owned hardware debug registers,
writes no game data, Context, code or result, then continues to natural exit.
This proves the actual capture construction without claiming execution of the
Supplier SAM, the original concat path or moving GC in that observation.

Captured-member tests now derive field facts and counts from real declarations.
The double-capture case passes five groups/twelve refusals, including swapped
declarations and omission of the last GC reference. The previous single-capture
case still passes five groups/ten refusals. Static-batch source replay passes
five groups/eight refusals, physical root qualification eleven refusals, and
the23 member plus15 mixed-namespace regressions pass.

Main has not returned. Help output, world creation, original client Vulkan
rendering, the complete automatic launcher startup and game-side multicore,
GPU and memory performance remain unfinished. No account/session test is run.

Current receipts are under `.boom/mapcodec-double-capture-v742-a`:
`original-code-a/verification.json`, `source-a/verification.json`,
`concat-source-a/verification.json`, `concat-tests-b/verification.json`,
`concat-machine-a/verification.json`, `runtime-machine-a/verification.json`,
`components-machine-a/verification.json`, `stackwalk-machine-a/verification.json`,
`support-machine-a/verification.json`, `code-machine-a/verification.json`,
`frame-machine-a/verification.json`, `image-a/verification.json`,
`PE-a/verification.json`, `run-a/execution.json`, `run-a/strict-reports.json`,
`capture-a/verification.json`, `capture-a/observation/capture.json`,
`source-tests-a/verification.json`, `member-tests-a/verification.json`,
`single-capture-regression-a/verification.json`, `root-tests-a/verification.json`,
`member-regression-a.log`, `batch-regression-a.log` and `next-frontier-a.json`.

## Original axw reference Function source preparation

This section records the preparation checkpoint before the full-image
integration below.

The next original method, obfuscated `axw.a(DynamicOps):Codec`, contains two
reference-capturing Function factories, CP143 and CP150. Source discovery keeps
both original sites rather than preparing only the first observed stop. They
capture one DynamicOps reference each, with independent generated Classes,
constructors, factories, SAMs and GC layouts. The two original implementations
are184396 and184395. Their generated namespace adds two Classes, six methods
and two reference fields.

Selecting the implementations also requires original Dynamic operations.
The current compiler delta contains ten original methods and46 compiler
procedures, with no new original Class states or removed diagnostic records.
It selects25 virtual/interface call sites,23 complete receiver tables and48
read-only dispatch fragments, plus one original StringConcatFactory data
fragment. The initial two implementation bodies remain the qualified inputs
to Lambda generation; the expanded original-code selection is recorded
separately. Selecting these methods does not establish full startup coverage.

The formal `scripts/original-dispatch-data-source.py` interface replays complete
tables and receiver constraints from the pinned original index and cached ASM.
It checks original Class bytes, constant-pool member and descriptor, opcode,
symbolic defining loader/owner, every original caller and the selected caller's
full Code identity. Every new site/table must have its exact cached data
fragment. Exports and imports are inferred from the complete read-only data;
the interface emits neither executable Code nor writable roots.

Receiver tables are never pruned to make the selection appear complete.
The receipt records101 table targets whose original Code is not selected.
These remain explicit pending targets: data qualification does not establish
their machine execution, and any future linked image must retain honest
diagnostics for unresolved execution paths. There is no replacement Java body
or successful return supplied for these targets.

The data tests pass four groups and eight refusals, covering unchecked deltas,
missing sites, receiver pruning, original Class/caller/loader mismatches,
changed cached digests and missing table fragments. Captured-member tests now
handle multiple generated Classes; the two-Class case passes five groups and
twelve refusals, including exchanged field identities and a missing later
Class GC prefix. The previous two-reference single-Class case also passes
five groups and twelve refusals.

The original/generated Code, nineteen runtime roles, Entry/diagnostic support
and both read-only data modules have paired assembler receipts. This is
preparation only: the new complete metadata/signature/archive graph, linked
image, actual PE qualification and undebugged original-entry rerun remain
unfinished. The latest executed image is still the428-object MapCodec image,
with Main110 and the stop at axw CP143. No new game, world, client-rendering,
launcher-completion or game-side performance conclusion is made.

Preparation receipts are under `.boom/axw-captured-function-v743-a`:
`original-code-c/verification.json`, `source-a/verification.json`,
`dispatch-source-a/verification.json`, `concat-source-a/verification.json`,
`original-data-machine-a/verification.json`,
`runtime-machine-a/verification.json`, `code-machine-a/verification.json`,
`support-machine-a/verification.json`, `dispatch-tests-a/verification.json`,
`member-tests-a/verification.json` and
`double-capture-regression-a/verification.json`.

## Original axw reference Function full image integration

Both original `axw.a(DynamicOps):Codec` Function factories, CP143 and CP150,
are now in the actual assembly image. Generated types112063 and112064 retain
one DynamicOps capture each at offset0, payload8 and GC reference prefix1.
Their methods are536991..536996 and fields195165..195166. New capacities are
112065 types,536997 methods and195167 fields, with106179 runtime rows. All50
normal additions and the existing200 hidden definition slots retain their
distinct domains. The two generated SAMs call original implementations184396
and184395; executing those SAMs is not established by factory construction.

Ten original methods and46 compiler procedures include the required Dynamic
operations. Twenty-five original virtual/interface sites use23 complete
receiver tables and48 read-only dispatch fragments. A separate original concat
data module belongs to `JsonOps.convertTo`, UID222096, CP153. Both data modules
retain original Class/Code, cached Source and defining-loader qualification.
The initial two implementation Code/body hashes remain exact in the expanded
selection. No original Class state is added by that selection.

The first link failed on101 table-target symbols. The incremental selector
had preserved its full receiver tables while omitting the original selector's
lazy-target diagnostic finalization. The new formal
`scripts/original-pending-method-source.py` replays the complete qualified
dispatch inventory, reopens each original Class and cached compiler record,
and checks the original method descriptor, Code digest, compiler stage and
absence from selected executable Code. It appends canonical existing fail-stop
entries for these targets; it supplies no Java implementation. All old row
bytes, helpers and procedures remain exact under a complete Source inverse.
The global diagnostic row count grows from132447 to132548. The101 targets
remain in the current Source closure's unprovided inventory. No receiver is
removed and no successful result replaces missing Code.

The pending-target tests pass five groups and ten refusals, including omitted
targets, selected Code, altered dispatch data, duplicate/reordered or mismatched
methods, shortened row counts and changed old helpers. Original dispatch data
passes four groups/eight refusals. Concat data passes three groups/eleven
refusals for both the new JsonOps site and the previous MapCodec site; the
test derives its site from the actual selection. The two-Class capture and
previous double-capture tests each pass five groups/twelve refusals. Static
Lambda replay passes five groups/eight refusals, and physical root aliases
pass eleven refusals.

Nineteen runtime owners, twenty member/signature/archive/capacity owners,
three StackWalker owners, two Entry/diagnostic owners, three original/generated
Code/storage owners, two data modules, the original-frame ROM and the CP ROM
form51 new or replaced objects. The final graph has50 actual/canonical
assembler pairs; its CP ROM is independently replayed. The complete signature
inventory still uses204 ABI1 and one ABI2 calls to the real assembly
canonicalizers. Original visible frames grow by ten to83499, while the six
generated frames keep their hidden flags.

Entry consumes56 total root spans,46 selected spans and50082 selected cells
through the formal FRAME952 snapshot. The new two-cell bank has two physically
qualified aliases. Ordinary roots29330, static-memory rows28278, other Entry
procedures, the original Main call and resource lifecycle remain exact. Only
the two fulfilled factory diagnostics are retired; pending method diagnostics
are added separately without changing existing procedures.

The433-object image retains382 parent objects, replaces46 and adds five.
All51 changed objects and three retained observer dependencies are freshly
materialized against its actual PE, including complete Source-bound bytes,
relocations, initial BSS, unwind and retained named-target closure. There is
no writable executable section, no new PE export, and the65270-export inventory
and assembly runtime DLL remain unchanged.

The undebugged original-entry run exits naturally86 after passing the prior
axw row2398. Strict reports pass with cleanup7, native error0, no held monitors
and Main110. The next stop is existing diagnostic row64266, independently
decoded as `com/mojang/serialization/Encoder.comap(Function):Encoder`, UID222069.
It identifies an unselected original method, with CP0/opcode0 in the diagnostic
record; it is not another identified invokedynamic instruction. This run
does not establish execution of the101 newly added fail-stop targets.

Two separate owned-process hardware execute observations stop at the two
Source/COFF/PE-qualified factory completions. Each original DynamicOps argument
is nonzero and equals the returned object's reference field exactly. The
objects have their respective generated types, payload8 and reference prefix1;
both original Contexts are clean. Each observer changes only owned hardware
debug registers, writes no game data/Context/code/result, then continues to
natural process exit. These are actual factory-construction witnesses, not
SAM, moving-GC or full-game execution claims.

Main has not returned. Help output, world creation, original client Vulkan
rendering, complete automatic launcher startup and game-side multicore/GPU/
memory performance remain unfinished. No account/session test is performed.

Current receipts are under `.boom/axw-captured-function-v743-a`:
`original-code-c/verification.json`, `original-code-d/verification.json`,
`source-a/verification.json`, `dispatch-source-a/verification.json`,
`concat-source-a/verification.json`, `original-data-machine-a/verification.json`,
`pending-source-a/verification.json`, `pending-machine-a/verification.json`,
`runtime-machine-a/verification.json`, `components-machine-a/verification.json`,
`stackwalk-machine-a/verification.json`, `support-machine-b/verification.json`,
`code-machine-a/verification.json`, `frame-machine-a/verification.json`,
`image-b/verification.json`, `PE-a/verification.json`, `run-a/execution.json`,
`run-a/strict-reports.json`, `next-frontier-a.json`,
`capture-a/verification.json`, `capture-b/verification.json`,
`pending-tests-a/verification.json`, `dispatch-tests-a/verification.json`,
`concat-tests-a/verification.json`, `concat-regression-a/verification.json`,
`source-tests-a/verification.json`, `root-tests-a/verification.json`,
`member-tests-a/verification.json` and
`double-capture-regression-a/verification.json`.
## Original Encoder and Decoder Code family integration

The actual `Encoder.comap(Function):Encoder` stop is covered together with the
original Encoder/Decoder family. Source selection requests74 unselected Code
methods across19 original Classes. Direct dependency selection adds two methods,
giving76 original methods and224 cached self-backend procedures. The original
Class bytes, Code digests, cached compiler provenance and every previous
selection remain independently checked. Fourteen original Class states are
added, without changing Java type/method/field identities or generating a new
normal Lambda Class.

The new data includes46 virtual/interface call sites, nine complete receiver
tables and55 dispatch fragments, plus12 original StringConcatFactory recipes
and their data pools. These are replayed with the formal complete-data interfaces. Three
table targets remain unselected:221716,221770 and221901. Twelve other new
frontiers are original LambdaMetafactory sites. None of these fifteen missing
paths is given an implementation or a healthy return.

The new `scripts/original-protocol-diagnostic-source.py` checks each unresolved
protocol against its original Class/CP, selected caller Code, exact cached
compiler binding, opcode186 instruction, descriptor and bootstrap declaration.
It only admits bindings explicitly marked unimplemented. Mixed canonical rows
then append the twelve protocol and three original-method stops to the existing
global diagnostic pool. Five source groups and thirteen refusals cover omitted
sites, changed Class/caller/descriptor/bootstrap/bindings, falsely implemented
bindings, duplicate/reordered records, categories, incomplete old tables and
changed old helpers.

Forty-five fulfilled original method/initialization stop procedures are retired.
Their row bytes and strings remain historical catalogue entries. All other
existing procedures and diagnostic helpers remain exact under the Source
inverse. The append extends the pool from132548 to132563 rows. The selected
Source closure records the new unprovided paths explicitly; no completeness
claim follows from resolving their linker symbols.

All fourteen genuine CLS2 descriptors and initialization-map entries come from
the original Class-state index and cached compiler Source. Their zeroed failure
references append to the existing ordinary root bank. No new original static
field is introduced. Ordinary roots grow from29330 to29344, while every old
root remains at its prior index. UFST is reprojected to the new bound and current
selected-Source digest; its28278 field rows remain exact. Source inventory also
retains real inline procedures and labels instead of inferring external imports
for local Code.

The original visible StackTraceElement directory adds76 records to83575.
The full namespace remains112065 types,536997 methods,195167 fields and106179
runtime rows, including the existing50 normal additions and200 hidden definition
slots. Signature packets, CP ROM, StackWalker guards and runtime DLL remain
unchanged. Entry and its FRAME952 snapshot remain the same actual object:
56 total root spans,46 selected spans and50082 selected cells. Its ordinary-bank
count is loaded through the dynamic Source symbol.

The436-object graph retains429 parent objects, replaces four and adds three.
Seven actual/canonical pairs cover14 assembler runs. All seven changed objects
and five exact retained dependencies are freshly materialized against the new
PE, including whole bytes, relocations, initial BSS, unwind and retained named
target closure. The retained dependencies include the actual Entry and JCLS.
The image has no writable executable section and preserves65270 PE exports.

The undebugged original-entry run naturally exits86 after passing Encoder.comap
row64266. Strict reports verify the new ordinary root bound, fourteen exact
zeroed failure cells, current UFST source identity, retained Entry, resource
cleanup7, native error0, no held monitors and Main110. The next real stop is
row64197: original `com/mojang/serialization/Codec$20.toString():String`,
UID221611/class26641. Its diagnostic denotes an unselected method with
CP0/opcode0; it is not an identified invokedynamic instruction.

A separate owned-process hardware execute observation stops at the actual
original comap body epilogue. Original Class/Code and constructor stores are
qualified separately: Encoder$1's `this$0` is at offset8 and `val$function` at
offset0. Both original arguments are nonzero. The returned real object is
type26676, payload16 and reference prefix2, with both fields equal to their
respective original arguments. Context is clean. Only owned hardware debug
registers are changed; no Java data, Context, code or result is written. The
process continues to natural exit. This proves original construction and return,
without claiming execution of all76 methods, encoding/decoding, SAMs or moving GC.

The concat source tests now accept the complete actual multi-site cohort and
also check sites whose conversions list is empty. An invalid conversion cannot
become accepted merely because a site has no conversion. The twelve-site cohort
and previous single-site MapCodec case each pass three groups/eleven refusals.
Complete dispatch data passes four groups/eight refusals.

Main has not returned. Help output, world creation, original client Vulkan
rendering, complete automatic launcher startup and game-side multicore/GPU/
memory performance remain unfinished. No account/session test is performed.

Current receipts are under `.boom/encoder-comap-original-code-v744-a`:
`inspection-b.json`, `source-a/verification.json`, `source-b/verification.json`,
`component-source-a/Class-state-source.json`,
`component-source-a/diagnostic-source.json`, `component-source-a/UFST-source.json`,
`machine-a/verification.json`, `dispatch-source-a/verification.json`,
`concat-source-a/verification.json`, `data-machine-a/verification.json`,
`frame-machine-a/verification.json`, `image-a/verification.json`,
`PE-a/verification.json`, `run-a/execution.json`, `run-a/strict-reports.json`,
`next-frontier-a.json`, `capture-comap-c/verification.json`,
`diagnostic-tests-a/verification.json`, `dispatch-tests-a/verification.json`,
`concat-tests-a/verification.json` and `concat-regression-a/verification.json`.

## Original Codec family Code and static storage integration

The actual Codec$20.toString stop is covered with the original Codec, MapCodec,
MapDecoder and MapEncoder families. The52-Class inventory requests331 missing
Code methods; direct dependencies bring the delta to350 original methods,
1019 cached self-backend procedures and39 original Class states. Original
Class bytes, method Code, compiler provenance and all prior selection facts
remain checked. No Java type/method/field ID or generated Lambda Class is added.

The data delta contains249 original virtual/interface sites,79 complete
receiver tables and328 dispatch fragments, plus32 original concat recipes and
their read-only pools. Complete dispatch data passes four groups/eight refusals;
the32-site concat cohort passes three groups/eleven refusals. The original
String conversions, including empty conversion lists, remain source-derived.

There are61 new unresolved invokedynamic sites: their bootstraps include both
LambdaMetafactory.metafactory and ObjectMethods.bootstrap. Original protocol
qualification passes five groups/thirteen refusals against their exact
Class/CP, caller Code, cached binding and bootstrap declarations. There are
also189 unselected original table targets. All receive honest canonical
fail-stop entries. No receiver table is pruned and no missing path receives
a Java implementation or successful result.

`scripts/original-diagnostic-reuse-source.py` checks whether a qualified pending
method already owns an exact original fail stop. Reuse requires the same
method/class identity, category, complete row, Class/Code digest strings and
canonical Context-stop control flow. A nonprocedure owner is rejected. It
accounts for the entire qualified cohort without modifying existing procedures.
This input has zero reusable entries and189 fresh entries; reuse behavior is
separately exercised by a canonical Source-only fixture. Four source groups
and eight refusals pass. That fixture is never counted as game execution.

The61 protocol and189 method entries extend the global pool from132563 to132813
rows.112 fulfilled method/initialization stop procedures are retired, with their
catalogue rows and strings retained. All other old helpers/procedures remain
exact. The current selected Source closure explicitly retains the250 new
unprovided symbols. Across the current complete-table cohorts,293 original
targets remain unselected; they are not a measured list of immediate startup
requirements.

Two new original private/static/final String fields named COMPRESSED_VALUE_KEY
belong to classes26698 and26741. Original fields98775 and98841 retain their
Field64 identities, access/kind/width/reference flags and initially unbound
address functions. Their actual COFF rows are checked against the original
field index. Storage is appended at ordinary-root indices29352 and29379.
The39 original Class-failure cells and these two static reference cells extend
the bank from29344 to29385 cells, with all old indices intact. No scalar static
field is added.

UFST is reprojected to29385 roots and the current selected-Source digest.
Its28278 old field rows remain exact, with the two new genuine bindings bringing
the directory to28280 rows. Strict actual-PE checks verify both original
Field64 rows, the exact new storage/root positions, initial zeroes and the
directory's current bounds and source identity. Neither Field64 cookies nor
the Java namespace are changed.

The original visible StackTraceElement directory adds350 records to83925.
Namespace capacities remain112065 types,536997 methods,195167 fields and106179
runtime rows, with50 normal additions and200 hidden definition slots. Signature
packets, CP ROM, StackWalker guards, Entry and runtime DLL remain unchanged.
Entry's existing FRAME952 snapshot still covers56 total root spans,46 selected
spans and50082 selected cells; the ordinary-bank size is loaded dynamically.

The439-object graph retains432 parent objects, replaces four and adds three.
Seven actual/canonical pairs account for14 assembler runs. All seven changed
objects and five retained dependencies are freshly materialized against the
actual PE, including whole Source-bound bytes, relocations, BSS, unwind and
retained named-target closure. The image has no writable executable section
and retains65270 PE exports.

The undebugged original-entry run naturally exits86 after passing old row64197.
Strict reports pass with cleanup7, native error0, no held monitors and Main110.
The next actual stop is row2391: original obfuscated `axw.<clinit>`, UID184397,
CP1407 at BCI26. It requests a zero-capture Function from LambdaMetafactory;
that request and subsequent startup remain unfinished.

A separate owned-process hardware execute observation stops at the original
toString epilogue. It confirms a real Codec$20 receiver and a returned original
String whose value is exactly `passthrough`, matching original CP82's UTF16
units. Context is clean. Only owned hardware debug registers are changed;
no game data, Context, code or result is written. The child continues to natural
exit. This proves that original method's literal return, not execution of all350
methods, all39 initializers, encoding/decoding or moving GC.

Main has not returned. Help output, world creation, original client Vulkan
rendering, complete automatic launcher startup and game-side multicore/GPU/
memory performance remain unfinished. No account/session test is performed.

Current receipts are under `.boom/codec-family-original-code-v745-a`:
`inspection-b.json`, `source-a/verification.json`, `source-b/verification.json`,
`component-source-a/Class-state-source.json`,
`component-source-a/diagnostic-source.json`,
`component-source-a/existing-diagnostic-reuse.json`,
`component-source-a/new-static-bindings.json`, `component-source-a/UFST-source.json`,
`machine-a/verification.json`, `dispatch-source-a/verification.json`,
`concat-source-a/verification.json`, `data-machine-a/verification.json`,
`frame-machine-a/verification.json`, `image-a/verification.json`,
`PE-a/verification.json`, `run-a/execution.json`, `run-a/strict-reports.json`,
`next-frontier-a.json`, `capture-return-a/verification.json`,
`diagnostic-tests-a/verification.json`, `reuse-tests-a/verification.json`,
`dispatch-tests-a/verification.json` and `concat-tests-a/verification.json`.
