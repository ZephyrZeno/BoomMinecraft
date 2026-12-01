# Shared constant-pool normal lambda Source

The additive `normal-lambda-shared-cp-source.py` library covers a source-checked
public REF5/REF9 LambdaMetafactory site whose constant-pool entry occurs in more
than one original method or bytecode position. It emits one compiler-owned
factory/Class contract and retains every original caller identity. It does not
link a runtime call site or grant Minecraft startup acceptance.

The existing normal lambda libraries remain unchanged. A site with one
occurrence delegates to the published instance source rule, including its
existing static-rule delegation. The shared branch requires the exact standard
metafactory and public ordinary REF5/REF9 member rules. It does not extend shared
static, private, special, constructor, alternate-metafactory, serialization,
caller-sensitive or signature-polymorphic domains.

## Inputs and API

The caller supplies the original `Sources` view from
`normal-lambda-source.py`, an original host Class record, a constant-pool index,
and, where needed, the selected original-source manifest. These inputs provide
the locked Class bytes, method IDs, loader/module graph, runtime type identities
and selected Code hashes. The library neither discovers an installed game nor
reads a running process.

The public functions are:

| Function | Input and result |
| --- | --- |
| `occurrences(sources, host, constant)` | Enumerates every matching original `invokedynamic` instruction in original method declaration order. Each row contains method ID, name, descriptor, PC and complete Code SHA256. |
| `site(sources, host, constant)` | Checks bootstrap, capture/SAM adaptation, access, annotations, module and loader constraints. Returns the unchanged single-site contract or a versioned shared contract. |
| `instructions(contract)` | Checks the single/shared provenance shape, primary occurrence and duplicate method/PC pairs. This structural check alone is not a fresh original-Class comparison. |
| `verify_contract(sources, contract)` | Independently re-enumerates the locked original Class, reprojects the complete contract and requires exact equality. Missing, duplicate or changed occurrences fail. |
| `instruction_origin(contract)` | Produces the legacy primary origin fields and, for shared contracts, the complete `host_instructions` list. |
| `verify_instruction_origin(sources, contract, origin)` | Rechecks the source contract and requires all primary/shared origin fields to agree. |
| `selected_callers(sources, contract, selection)` | Checks every caller against the selected original method identity and its provided entry/body hashes. It does not infer coverage from only the first caller. |
| `generated_class(contract)` | Returns Class bytes through the unchanged maintained instance Class writer. It does not write a file. |
| `record(..., type_id, method_id, field_id, class_file, host_mirror)` | Returns a proposed generated record and Class bytes using explicitly supplied IDs and the original host mirror. It does not allocate IDs, reserve a namespace or publish metadata. |

`record` requires nonnegative integer IDs. The caller remains responsible for
proving that they are free in the current complete namespace and that the
projected layout, method/field records and capacity joins are valid.

The source projection clones the maintained `instance_site` function through
two exact, reversible text seams: the occurrence-count guard and the addition
of the complete occurrence list. The receiver, access, module, loader, arity,
cast, annotation and return checks remain intact. Import fails if the expected
maintained source seams change. Single-site calls bypass this clone entirely.

## Shared provenance

The `source_instruction` field remains the primary original instruction. A
shared contract additionally contains `source_instructions`, with every original
occurrence in declaration/PC order. Generated origin metadata similarly retains
the primary fields and adds `host_instructions` for the complete list.

A consumer must rederive that list from the original Class. Keeping only the
primary method, merging hashes, accepting a caller count, or deleting the old
single-occurrence guard does not establish the complete source contract.

The implementation is an explicit compiler rule for the exact supported
LambdaMetafactory profile. It does not implement general bootstrap resolution,
merge arbitrary bootstrap call sites, or claim that all JVM linkage semantics
are available.

## Current original ProviderUtil site

The locked log4j-api 2.22.1 `ProviderUtil` Class is 7,188 bytes with SHA256
`9be709b1fd7a2d7135145e33f6818a396294dafa5879e33766fb1cff8f3bf1fa`.
Its original Class identity is 52048 in the current server source namespace.
CP43 is `accept(Collection)Consumer`, bootstrap index 1, with these arguments:

- Erased SAM: `accept(Object)V`.
- Instantiated SAM: `accept(Provider)V`.
- Implementation handle: REF9 `java/util/Collection.add(Object)Z`.

The two original instructions are:

| Original method | PC | Complete Code SHA256 |
| --- | --- | --- |
| 510913, `ProviderUtil.<init>()V` | 31 | `5cf7b5a934ce12891c82367219aad7ab940835fe86f584f4f43decbe0f3c9b96` |
| 510916, `ProviderUtil.loadProviders(ClassLoader)V` | 28 | `dfb3f78dfe3cb562eaebb236a1c3200653c734ff16080007ccaeba52b0d0193e` |

Both are represented by the single compiler binding
`boom_batch_call_52048_43_186`. The proposed generated Class has one reference
capture, `Collection c0`. Its SAM loads that receiver, casts its argument to
`Provider`, issues `invokeinterface Collection.add` with argument count 2,
discards the boolean result with `POP`, and returns void. No abstract
`Collection.add` declaration is converted into a Java body.

## Verification scope

`verify-normal-lambda-shared-cp-source.py::semantics` independently parses the
generated Class. It compares the header/interface, declared capture fields,
three-method inventory and declarative instruction sequences, including the
receiver/cast/interface-count/result-discard behavior. When a record is given,
it also checks the recorded method Code lengths and hashes.

`verify_record` combines those Class semantics with complete original Code/PC
provenance and, when a selection is supplied, selected-caller checks. Its
`verified` result does **not** prove the complete metadata layout, global ID
uniqueness, runtime type/field/method capacities, GC root registration, selected
dispatch tables, native object closure, linked PE identity or runtime behavior.
Those are separate admission gates.

The explicit-source test suite in `tests/normal_lambda_shared_cp_source.py`
accepts a driver-supplied locked input set; it does not discover unpinned inputs.
The 12 checks cover the real two-occurrence contract and generated interface
semantics, wrong/missing/duplicate occurrences, missing complete provenance,
wrong PC, missing origin or selected secondary caller, a resealed omitted
result discard, the source inverse, and an existing single-site contract/Class
remaining byte-for-byte equal. These are pure Source checks, not native tests.

## Existing callable frontend and current graph

The current Source selection contains exact Collection class6288 / method62420
interface recipes using table12398. A source-selected function hash does not by
itself identify an object in the current linked image.

For actual373, the public `boom_batch_call_889_130_185` frontend was found once
in the actual composition, in the original logging-bulk-v313-a
`parallel-assembly-835848c1eb6540ebaa17bddf6804b1b0/0090.obj`, SHA256
`6e580a45ccfae74256c119e70fc24450f9cf9c713a526546065d9511175173c8`.
Its 19-byte COFF sample names `boom_batch_vtable12398` and its exact receiver
constraint record. The shared table resides in the selected-dispatch unit;
the callable frontend resides in an original Java code object.

The later source selection's `objects` paths did not name that retained actual
object. Looking only in the selected-dispatch object's exports, or restricting
lookup to the later Source object's paths, therefore produced false missing
frontend results. Current composition identity plus exact COFF symbol and
relocation evidence is required. This evidence establishes an existing
frontend; it does not prove that every concrete receiver target has completed
or that a future lambda SAM has executed.

## Sparse append remains separate

The actual373 source plan preserves 1,870 ordinary generated lambda identities
and 184 later hidden identities across 23 templates. The proposed new normal
lambda is placed after the whole current namespace, at type111999,
methods536815–536817 and field195135, producing proposed capacities
112000 / 536818 / 195136. Its 670-byte Class and generated assembly text are
source artifacts. The Source allocator plan has not been connected to runtime
metadata.

The legacy normal append helpers assume that the normal dense tail is the
current tail. Its type end111815 is now followed by the hidden suffix, so those
helpers cannot be used as an already admitted append pipeline. A subsequent
integration needs an explicit current global allocation view; current-source
JCLS/RTYP/field/reflection/constructor/Trace projections; the fresh Consumer
receiver dispatch row; strict coupled capacities and signature-key rebasing;
and a registered failure root for the new compiler-generated Class. A failure
root in a new object is not presumed contiguous with the old normal-root span.
The existing 23 HCD policies and 184 HCD slots must be preserved.

Removal of the one shared CP43 diagnostic stub, machine/PE checks, native
validation and actual original-path observation remain pending. The actual
captured Collection type has not been inferred. New factory, constructor and
SAM execution is not established. `fullGame=false`; this Source library does
not establish Main completion, a client window or playable Minecraft.
