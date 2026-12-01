# Ordinary Lambda batches over the global namespace

`post-hidden-normal-batch-runtime-source.py` is a pure Source library. It checks
one explicit ordinary-Lambda batch and returns a namespace view plus nineteen
runtime metadata Source plans. It does not allocate IDs, reserve HCD slots,
produce executable method bodies, assemble, link, register roots, or grant graph
or runtime admission.

The first controlled fixture has six classes, eighteen methods, and one reference
capture field. Its tiny IDs and Class inputs are test data. This library assigns
no actual identities; actual batch allocation and admission are separate inputs.

## Inputs and lineage

The namespace entry point is:

```python
namespace(parent_ref, parent, prior_ref, prior, prefix_ref, prefix,
          record_inputs, root_storage_plan)
```

Each artifact reference contains an absolute `path` and a `digest` with `size`
and `sha256`. Parent, prior namespace, prefix, and new-record JSON files must
match their supplied complete views. The linked-parent fields are input facts;
this library does not independently verify the parent PE or its natural run.

`prefix` is the retained original normal-Lambda expansion. `prior` contains the
complete `all_slots` and `templates` HCD catalogues, its global capacities, and
all prior post-prefix ordinary classes. The latter are read from
`all_normal_additions`, falling back to `normal_additions` for the first
post-hidden view. The legacy `one_extra_normal` field, when present, must agree
with its single retained record.

`ledger(prefix, prior)` merges the original ordinary prefix, HCD definitions,
and later ordinary additions. It verifies complete, disjoint Type, method, and
field occupancy from the original ranges to the explicit global capacities.
HCD IDs must remain ordered but can have ordinary-class holes between them.
HCD slots need not occupy the global tail. The known 663 parent retains 1,870
prefix ordinary classes, 184 HCD slots in 23 templates, and ordinary class
111999 as separate occupied identities.

Each `record_inputs` item contains `record_ref`, the matching `record` JSON view,
and its `class_bytes`. The maintained shared-CP or private-own verifier checks the generated Class
semantics against the supplied contract. The batch library additionally checks
the exact Class digest, declaration order, method Code digests and lengths,
Trace flags, reference capture layout, explicit tail IDs, runtime name, mirror
domain, TYPE ancestors, and original instruction-origin structure. Methods are
the constructor, `$capture`, and SAM in that declaration order.

The caller must separately reverify the original Class/Code/PC/CP contract with
`verify_contract(sources, contract)`, and selected front doors using the maintained
Source APIs and explicit current composition. `normal_record` does not construct a `Sources` universe and does
not prove arbitrary caller-provided original facts, complete metadata layout,
machine availability, or runtime dispatch closure. This obligation appears in
the returned model rather than being silently treated as verified.

New IDs are caller inputs. Each class must equal the next global Type tail,
its three methods must equal the next method tail, and its actual captures must
equal the next field tail. Duplicate factories and runtime Class names are
rejected. All old records and HCD data are retained unchanged in the new view;
new ordinary classes never enter `all_slots` or `templates`.

## Failure roots

`root_storage_plan.mode` is either `individual` or `contiguous`. Each span
provides its `symbol`, `count`, ordered `type_ids`, and a checked `assembly`
artifact.

For individual storage, every class owns its canonical
`boom_lambda_failure_root<TypeID>` symbol and exactly one `QWORD 1 DUP(?)`
cell in `.data?`. Six independent roots mean six additional spans; adjacency
is never inferred from successive IDs or neighboring labels.

A contiguous plan needs one explicit Source-owned `QWORD N DUP(?)` array, a
public canonical symbol for every class, and each exact `EQU array+8*index`
alias. The plan proves only the declared Source shape. Object-section size,
relocations, physical alias addends, native-root consumer registration, and
registration before any Class ensure are required later. Existing root spans
are retained through the immutable parent and are not merged with new storage.

## One runtime projection

```python
plans, model = project_units(summary, prefix, prior, namespace, class_blobs,
                             current_units, normal_proof,
                             raw_reader=original_class_reader)
```

`current_units` supplies the actual nineteen predecessor Source/object
references. `normal_proof.per_record[str(type_id)]` supplies the explicit
`host_type_id`, `interface_type_id`, and `type_ids` mapping for that record's
Object and capture descriptors. Identical descriptor spelling is not used to
share type facts across different loader domains. `normal_proof.original_classes`
contains the finite original dispatch declarations as checked `class_file`
references with `type_id` and `name`. Their method counts and UIDs are joined
to the parent's current MHRM declaration ranges.

The projector invokes the mature nineteen-role Source body once for the whole
batch. Five bounded edits adapt that body, and a complete reverse transform
must reproduce the old function text exactly. Every emitted plan also uses the
existing `R.Edit` complete-Source inverse against its own current predecessor.
The returned model carries the adaptation edits and their inverse proof.

The roles cover RTYP/TYPE directories and runtime rows, JCLS identities and full
names, Unsafe array/field metadata, Class lookup capacity, selected dispatch and
initialization maps, Trace methods, Class flags, Unsafe initialization,
builtin-loader capacity, reflection constructors and constructor invocation,
reflection arrays, Access context, and the three registrar dimension seals.

UFMP reconstruction interleaves retained HCD fields and prior ordinary fields
in global Type order. New normal captures use real declaration order and
Field64 records. UFMP name-arena capacity counts the field names, such as the
two UTF-16 units in `c0`; JCLS separately stores the complete runtime Class
name. No empty field-name or Class-name padding stands in for the real name.

`runtime-globals` appends references to the new Code unit's FMAP records.
Executable FMAP callbacks, TYPE, LOUT, SALC, initializers, methods and failure
storage remain owned by the Code/storage producers. The batch projector emits
none of those executable bodies and does not duplicate their definitions.

For selected dispatch, eligibility is checked separately for every table:
its original declaration holder must be an ancestor of that receiver. Thus a
Function table receives Function classes, a Predicate table receives Predicate
classes, and a Consumer table receives Consumer classes. Every retained row is
preserved exactly. An exact SAM signature maps to that class's SAM UID; concrete
Object or directly implemented-interface declarations retain their source UID.
Wider superinterface default resolution is explicitly rejected until a
source-owned resolution extension exists; an ancestor list alone is not enough
to choose among overriding defaults. Every new SAM must have an actual matching
dispatch table.

Zero-capture constructors retain their real `()V` ABI: RTCN parameter pointer 0,
CINV argument count 0 and parameter pointer 0. No empty `DWORD` or fictional
parameter array is emitted. Nonempty constructors use each record's original
capture-type facts. Access domain aliases are selected independently from each
record's original host. The library does not grant the host's nest access. The
separate member producer must join the actual Class attributes and any explicit
hidden-nestmate lookup proof to the current original host's nest metadata.
An absent Classfile NestHost attribute alone does not establish the effective
nest of a VM-created hidden nestmate.

## Validation and remaining integration

The pure test runner uses temporary synthetic Class and metadata inputs, with
no `.boom` dependency in its code and no machine/native operation. Fourteen
tests cover interleaved retained occupancy, parent/source/Code/ID failures,
root-span shape and bad aliases, actual UFMP/dispatch/constructor output,
per-host Access aliases, wider-default refusal, and one complete nineteen-plan
projection with all Source inverses. The complete projection is a controlled
Source-format fixture, not a current-game graph or machine result.

After review, an authorized actual batch still needs current original-contract
reverification, explicitly allocated records, the original Class/type facts,
the full nineteen Source projections against the chosen parent, new Code and
member/coupled metadata, HCD global-capacity synchronization with its unchanged
slot map, real signature canonicalization, root registration, machine/PE
validation, and a natural run. The library emits no member/coupled plans and
calls no canonicalizer. It does not advance any linked image or claim that a factory, constructor, SAM,
original Java entry, or complete client has executed.

Run from the repository root after installation, or use the ignored candidate
path before publication:

```text
D:/Dev/Python312/python.exe -B -I tests/post_hidden_normal_batch_source.py -v
```


## Private-own Source contracts

The batch API also accepts the maintained
`normal-lambda-own-private-special-normalized-reference-z-v1` rule. The original
implementation handle remains REF7. A separately checked normalization proof
allows the generated own-private call to use REF5 / opcode 182. The original
host and declaring Class must be identical, with the exact source hash, loader,
module access and private nonstatic method proof. The generated Class is checked
by `verify-normal-lambda-private-source.py`, independently of its generator.
`semantics_verifier(contract)` selects this verifier; `record_semantics(record,
blob)` checks a complete controlled or caller-supplied record.

`verify_contract(sources, contract)` replays the maintained private-own `site`
API and requires the complete original contract to match. REF5/6/9 ordinary
contracts retain the original shared-CP Source verification. A coherent public
REF5 relabel cannot use the private proof to bypass original-site verification.
Private non-overridability applies to that private method, and does not turn
virtual calls inside its original Java body into direct base-body calls.
The batch layout remains reference-only ABI2; broader boolean-capture support in
the private generator does not grant that layout to this batch projector.

## Explicit private input test CLI

`tests/post_hidden_normal_batch_private_source.py` takes an explicit immutable
Source-only handoff. It has no dependency on a particular ignored cache path,
Class ID, original method ID, CP index or runtime image. Required handoff fields
are `verified=true`, `source_only=true`, `contract`, `generated_Class`, `facts`,
`formal_private_API` and `formal_private_Class_verifier`. Artifact references use
absolute paths plus exact size and SHA256. Facts supply `original_Class`, matching
`contract` and `generated_Class` refs, `original_Object_constructor`,
`original_host_mirror` and `original_Source_base`. A full replay additionally
requires that base's `batch`, `plan`, and checked summary/verification/plan/Class/
method index references. The caller chooses its own retained Source archive.

The CLI checks the supplied original host Class's caller name, descriptor,
Code SHA, PC and invokedynamic CP, plus the original private declaration and Code.
Those finite checks alone do not establish numeric UID provenance, selected
machine availability or original-site eligibility. The default full mode opens
that explicit original `Sources` universe and calls `verify_contract`; it also
rejects changed original Code provenance and a coherent public REF5 relabel.
The receipt records whether this full Source replay actually ran.

The generated-Class and record tests use the real supplied Class bytes, but the
record IDs **16**, **56..58**, and first capture field **23** are deliberately
controlled test identities. They are never inserted into a namespace, a runtime
projection or a root registry. The thirteen finite negative cases cover wrong
host/declaring Class, public/protected/static access, REF7 replacement, rule or
opcode relabelling, non-overridable proof removal, foreign loaders, direct-body
shortcuts and generated Code corruption. Full mode adds the two original-Source
negatives, for fifteen. These counts remain separate from the fourteen
controlled batch tests.

Run the controlled tests without private inputs:

```text
D:/Dev/Python312/python.exe -B -I tests/post_hidden_normal_batch_source.py -v
```

For a finite preflight that does **not** read large original Source indices:

```text
D:/Dev/Python312/python.exe -B -I tests/post_hidden_normal_batch_private_source.py --private-source-handoff <absolute-handoff.json> --private-source-handoff-sha256 <sha256> --validate-inputs-only --receipt <fresh-output.json>
```

Omit `--validate-inputs-only` for a full explicit original-Source replay. The
preflight receipt states `original_Source_replayed=false`, leaves original-site
eligibility unverified, and lists deferred checks. A successful preflight is not
a substitute for the full replay. Neither mode assembles, links, invokes a
canonicalizer, runs Native/Guest code or allocates actual IDs. Receipt outputs
must be fresh; every directly consumed input is checked again before sealing.

## Publication evidence and limits

The published API and fourteen-test suite preserve the frozen 674 API and its
original controlled tests byte for byte. Round 674's retained Source verification
already recorded fourteen equal controlled outcomes, one real original private
Source replay and fifteen rejected mutations. Publication preparation reuses
that history; its fresh finite preflight has thirteen negatives and explicitly
defers full original-Source replay. These are different scopes and are not added
together as new runtime coverage.

Actual metadata and Code generation, root spans, physical COFF/PE comparison,
Native tests, class initialization and natural-run observations remain separate
receipts. This Source library and the controlled/private tests do not establish
factory or SAM execution, Java callback behavior, or complete Minecraft startup.

Formal-path publication replayed all fourteen controlled tests and the full
explicit original private Source/Class CLI. The latter passed fifteen rejected
mutations with `original_Source_replayed=true`; it remains a Source test using
controlled record IDs, separate from actual game execution.

The first real seven-Class integration is documented in
[the batch runtime record](NORMAL_LAMBDA_BATCH_RUNTIME.md). It uses this exact
API byte sequence, with separately assigned actual IDs, compiled Code and
metadata, physical roots, linked-image admission and a natural-entry observation.
The actual Source projection completed twice: the first complete projection
failed a later declaration-spelling assertion, and a bounded second
materialization retained identical successful files. This does not change the
API's one mature nineteen-role call per invocation or imply one invocation
across that recovery.
