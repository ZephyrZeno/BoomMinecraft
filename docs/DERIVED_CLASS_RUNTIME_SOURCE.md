# Derived hidden-Class runtime metadata source

`scripts/derived-class-runtime-source.py` is the first reusable metadata append
stage for the source-bound static hidden-Class profile. It replaces per-image
AST rewriting of the metadata producer. It runs during translation/build
preparation; game execution remains assembly.

The admitted Classfile has Java 21 Class metadata, `java/lang/Object` as its
superclass, no interfaces or instance fields, one static final LambdaForm
reference, and two original static methods: an invocation entry and `<clinit>()V`. The
definition source domain remains bootstrap LambdaForm lookup, flags10 and
requested initialization. Nesting attributes and other layouts are rejected.
The original parser, original Code hashes and VM-annotation Frame flags must
match each supplied namespace record. This stage emits no Java method body.

The independent `lambdaform-mh-static-entry` source profile keeps this same
bootstrap MH ClassData lifecycle while obtaining the entry name and full
descriptor from the original Classfile. It requires exactly one ordinary
static nonnative entry at declared ordinal0 followed by the real static
`<clinit>()V` at ordinal1, plus the original `_D_0` field. The observed
`collector(Object,Object,Object)Object` is one input, not a new name or
descriptor allowlist. Other ordinary entry names use the same source rule.
The namespace and new slots carry `definition_profile` explicitly; the
human-readable lifecycle `profile` remains unchanged. The earlier `invoke`,
DMH static, Special, delegate and injected-invoker source profiles retain their
existing entry guards and output records. Full Code/Frame checks and all nineteen
metadata emission algorithms remain unchanged. This source profile does not
admit any opcode or make a compiled entry available; the compiler and actual
provider receipts still decide those capabilities.

The invocation entry can be the existing `invoke` or either observed DMH static entry:
`invokeStatic(Object,Object,I)Object` and
`invokeStatic(Object,Object,I,Object)V`. These are explicit descriptor choices;
the I parameter is not erased to Object, and Void is not an object result.
Other scalar/return combinations are not admitted by this DMH extension. Only
the source validation domain is extended. The nineteen emission functions,
retained prefix handling and original Code/Frame checks are unchanged.

The separate namespace profile `lambdaform-dmh-special` accepts the explicit
observed static Java entries `invokeSpecial(Object,Object,Object,I,Object)V`
and `invokeSpecial(Object,Object,Object)I`. Both have method access8. Their
original `invokestatic` calls are respectively
`MethodHandle.linkToSpecial(Object,Object,I,Object,MemberName)V` and
`MethodHandle.linkToSpecial(Object,Object,MemberName)I`; the latter result is
returned by original `ireturn`, without boxing or conversion to a reference.
The method name does not change the Java declaration into an instance method. The
`lambdaform-dmh-static` profile retains exactly its two descriptors above;
the profiles reject each other's entry names and descriptors. I, Void and the
trailing MemberName remain explicit source types. Runtime metadata emission
does not establish the target MemberName's access or native callability.

The independent `lambdaform-mh-delegate` namespace profile admits only
`java/lang/invoke/LambdaForm$MH.delegate(Object,Object,I,Object)V`, declared
static with access8. Its original Code casts the incoming receiver, performs
ordinary virtual `DelegatingMethodHandle.getTarget()MethodHandle`, then calls
`MethodHandle.invokeBasic(Object,I,Object)V` on the returned handle. This
metadata admission preserves both call forms and does not replace the virtual
call with a fixed target. The earlier MH `invoke`, DMH static and DMH Special
profiles retain their original entry domains.

The captured spread form `LambdaForm$MH.invoke(Object,Object)Object` also uses
the existing `lambdaform-mh` profile; it needs no namespace/runtime source
rule change. Its original Code first calls `checkSpreadArgument(Object,int)`
with expected length2, casts the argument to Object[], reads elements0/1, and
executes three `invokeBasic` calls. The new ordinary helper binding, array
operations and both repeated CP occurrences remain obligations of the original
bytecode compiler and support producer. Metadata admission preserves their
Code/Frame identities and does not implement a spread adapter itself.

## Library interface

```python
plans, model = project_units(
    summary, prefix, prior_slots, namespace, raw_class, current_units,
    raw_reader=None, progress=None,
)
assemblies = render(plans)
```

`summary` is the explicit original batch summary. `prefix` is the original
generated-Class expansion before the hidden definitions. `prior_slots` is the
complete ordered list of retained hidden identities. The function reconstructs
the effective prefix from those two inputs; it never allocates or renumbers
their Class, Type, method, field or array IDs.

`namespace` supplies the new slots, old/new type/field/method capacities,
`lookup_type`, `flags`, `initialize`, and the exact `class_file` artifact.
Optional name-unit, page and runtime-row dimensions must equal the calculated
values. If `all_slots` is supplied it must equal `prior_slots + slots` exactly.
Every slot carries its real mirror/name, two source method records, one static
field record, original Class SHA256 and zero-instance layout. `raw_class` is
the actual Classfile byte string. Each new mirror/name/declaration/Code/Frame
record is checked against it.

`current_units` is a role mapping or a list of current unit records. Each record
has `role`, `assembly` and `object` artifact references. These must come from the
actual current graph, including any later corrections. The producer validates
source artifacts and preserves their `object` references as replacement
provenance; it does not certify a linked PE or native object availability.
`raw_reader`, when supplied, is the existing original-byte Class reader used to
reconstruct the earlier generated-field prefix. The default uses the installed
source helpers. `progress(role)` is called after each complete unit projection.

The result contains nineteen ordered plans with complete MASM `text`, original
source/object references, exact edit ranges and a complete source inverse.
There are no filesystem writes in `project_units` or `render`. The model records
calculated old/new capacities, UTF16 name units, Field64 pages, runtime rows and
definition counts. No historical image number or capacity is an algorithm
parameter.

The plans cover RTYP globals/rows, JCLS identities/names, Unsafe array scales and
field metadata, forName capacity, initialization-map and Frame tails, Class
flags, Unsafe class initialization, builtin lookup capacity, constructor and
constructor-invocation capacity, reflection array ranges, Access metadata, and
the three resource registrars. Every registrar checks and retains all four
UFMP dimensions: types, fields, UTF16 name units and pages. Static fields keep
their unbound-static Field64 representation; no instance FMAP is invented.
All existing source outside the declared edits remains exact.

## Command line

```text
python scripts/derived-class-runtime-source.py \
  --summary SUMMARY.json --prefix PREFIX.json \
  --prior-slots PRIOR-SLOTS.json --namespace NAMESPACE.json \
  --units CURRENT-UNITS.json --class-file CAPTURED.class \
  --output dist/derived-runtime-source
```

The prior-slots file is a JSON list, including an empty list for the first
append. Current-units is a JSON list or role mapping. Output must be a fresh
project `.boom` or `dist` directory. The CLI writes the nineteen ASM files and
`source-plans.json`; it does not assemble, link or run them. Input artifact
references are recorded separately from native/whole-graph admission.

The definition bank/template directory, original compiled Code, canonical
Class literal and invocation thunks, static/failure storage and registered root
spans remain separate stages. So do member directories, constant-pool ROM and
coupled dense consumers such as BSPC, MHVR, UAIP and UFST. Appending these
nineteen units alone does not complete an executable graph or weak-Class
unloading. The existing fixed-image no-Class-unloading profile is unchanged.

## Source replay scope

The development replay compares the complete generated source with the three
previous real append stages, with a source inverse for every one of the57
plans. The second and third stages reproduce all nineteen files byte for byte.
For the first stage, sixteen files match exactly. Its three historical
registrar files omitted the UTF16-name capacity update; this producer applies
only that necessary dimension correction. That difference is reported
explicitly rather than calling those three files byte-equal. No ML64, LINK,
Java execution or Guest run is repeated for this source refactoring.

The later DMH admission change preserves the emitting functions' complete ASTs.
The four preceding real namespaces also produce the same prepared source and
dimensions before and after that validation change. This check reuses the
earlier complete-source replay and the separately generated fourth-stage
source; it does not claim a fresh76-file replay. The captured DMH input and
negative descriptor/Code/Frame mutations are checked independently.

## Caller-sensitive injected invoker

The independent `caller-sensitive-injected-invoker` profile admits the observed
JDK BindCaller template. Its raw Classfile name is `InjectedInvoker`, while the
definition request names it `lookupHost$$InjectedInvoker` in the host package.
The two names remain separate. The source proof pins the complete captured
Classfile, actual parent/request, original lookup Class and archive, loader,
module and effective nest host. A template identity includes these definition
domain facts as well as its bytes; another caller may use the same raw bytes
without sharing a Class identity or consuming this caller's slots.

The source Class has access `0x22`, no fields, no initializer, and two real
static methods: `invoke_V(MethodHandle,Object[])Object` and
`reflect_invoke_V(MethodHandle,Object,Object[])Object`. Both keep their original
Code and annotation-derived Frame flags. Their callsites use exact full
MethodTypes, including the original bootstrap Object[] type. Cross-loader
reference resolution requires its own source binding; an array is not erased
to Object or replaced with a newly allocated Type ID.

Namespace CLI option `--definition-source SOURCE.json` is mandatory for this
profile. The observed flags are3, initialization is requested, and classData
is exactly the canonical lookup Class mirror. The app loader and ProtectionDomain
are verified against existing registered host roots by the separate ASM policy
provider. The namespace never stores captured oop addresses. Hidden mirrors use
the actual nonbootstrap loader/module; Access aliases and nest membership are
distinct explicit fields. ClassRows64 carries loader and package, while module
identity belongs to JCLS. `project_named` in
`scripts/derived-class-members-source.py` checks the source host against that
actual member row and copies its effective nest rather than assigning the new
Class as its own nest host. The existing flags10 member path keeps its original
package and non-nestmate rules.

These slots carry `fields=[]` and `initializer=None`, with no `static_field`.
Their independent original ClassState ABI2 descriptor starts at state0 with a
null initializer and cause-root pointer. `boom_class_ensure32` performs its
normal NoWork state transition to2; no Java noop body or static LF cell is
invented. Class mirror roots still grow, but this profile adds no standalone
static/failure root bank. Field IDs, UFMP UTF16 units and page dimensions remain
unchanged while Type and real method capacities grow. Retained slots may mix
the old one-field LF profile with this zero-field profile.

`scripts/hidden-class-bank-policy-source.py::data_assembly_v4` renders the
HDCP256/4 template directory, exact defined-name spans, Policy64 directory and
source-owned slots. Its policy rows match the independent ASM ABI4 provider.
It is a pure renderer and allocates no IDs or Java objects. The original
ABI1/2/3 renderers and kernels remain available unchanged. Source tests cover
the named domain, NoWork layout, exact array parameters, immutable source
prefixes and invalid name/host/loader/nest/policy inputs. Native definition,
original Java execution, linked graph admission and weak-Class unloading each
require separate evidence; the fixed-image no-unloading profile remains.
