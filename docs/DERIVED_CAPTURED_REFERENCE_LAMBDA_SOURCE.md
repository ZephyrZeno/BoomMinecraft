# Captured hidden reference-lambda metadata

The `caller-captured-reference-lambda` source profile preserves a captured
Classfile with real instance fields, its private constructor and public SAM.
It is separate from the older static LambdaForm and caller-sensitive
InjectedInvoker profiles. The bytecode compiler still owns Code admission and
emission; metadata preparation does not execute either method.

`derived-class-namespace-source.py --profile caller-captured-reference-lambda
--definition-source <receipt>` validates a current parent/capture/source tuple
through `derived-captured-lambda-source.py`. The receipt pins the original host
Class and archive, effective nest, original interface Class, bootstrap signature
type index, complete captured bytes and native arguments. Captured heap addresses
never become ROM constants. The same bytes in another lookup/name/loader domain
remain a separate definition template; each successful reservation has a fresh
Class/Type/Method/Field identity.

The current bounded domain is a Java 21 final synthetic Class extending Object,
one simple public functional interface, one to sixteen private final bootstrap
reference captures, a private constructor whose parameters match those fields,
and one zero-argument reference-return SAM. Methods have real Code and no
privileged annotations or extra reflection attributes. The request is an
application-loader hidden nestmate with flags7, `initialize=true` and NULL
ClassData. Primitive captures, extra methods, serialization, weak unloading and
unlocked definitions require independent source/runtime support.

The first observed instance has `Class arg$1` and `ClassLoader arg$2`, at offsets0
and8. Its LOUT2 payload is16 bytes with two GC-scanned references. The original
15-byte constructor calls `Object.<init>` and writes both fields; the original
12-byte `run` reads them and calls `ServiceLoader.load(Class,ClassLoader)`.
Constructor/SAM Frame flags remain5/4. The CallerSensitive declaration belongs
to the original ServiceLoader method; hidden identity does not add ignored or
privileged Frame bits to `run`.

The namespace retains original method ordinals, adds two FieldIDs per definition
and supplies `slot.fields == slot.layout.fields`. Each field carries its real
holder, declaration index, name, descriptor, modifiers, offset, reference flag
and eight-byte width. There is no `_D_0`, static capture cell, fake initializer
body or new standalone static/failure root span. Ordinary instances retain their
captures through normal heap scanning; expanded existing JCLS/Access banks own
canonical Class/domain roots.

`derived-class-runtime-source.py` uses
`derived-captured-lambda-runtime-source.py` for the additional projections:

- Actual Row40 payload/reference counts and TYPE/LOUT hierarchy, with the
  original interface included in the ancestor set.
- Genuine Field64, FMAP record and leaf address callback per instance FieldID.
  The callbacks append to `runtime-globals`; the TYPE support unit does not
  define duplicate maps. Static-only definitions keep absent instance maps.
- Complete existing interface and inherited Object dispatch tables, with fresh
  receiver rows appended after the exact old prefix. No SAM direct-call shortcut
  replaces ordinary dispatch.
- Real Constructor Row80/range and constructor invocation records/sites, keeping
  declared slot0, original modifiers and parameter type identities.

The existing nineteen source roles, UFMP dimensions, Frames, Class/loader/module
rows, Access aliases and registrar dimensions grow together. Every `R.Edit`
plan carries a complete inverse to its actual previous ASM. The old LF and
InjectedInvoker output paths remain unchanged.

`derived-class-members-source.py::project_captured` projects the real SAM into
NMTH144/MHCT and retains both declarations in ClassMethodRange8. It appends the
original interface-holder identity/count and copies the actual host's
loader/package/effective nest into ClassRows64. Constructors remain separate
RTCN rows; they never masquerade as ordinary NMTH144 records or intrinsic IDs.
New raw entries are dependencies until the compiler's actual object is verified.

`hidden-class-bank-captured-source.py::data_assembly_v5(model, slots, classfiles,
...)` uses the original256/64/64-byte pool/policy/slot layout. In addition to the
ABI4 inputs, `model.template_definition_sources` supplies a source receipt for
every new profile3 template. Legacy entries may be NULL. Policy3 requires flags7,
initialize mask2, ClassData mode3 (must be NULL), zero ClassData type/layout,
hidden mirror flags2, nullable initializer, zero static root cells and two real
methods. The ABI1..4 renderers are untouched; old-only bank rendering matches
ABI4 after changing only the pool version back to4.

No own `<clinit>` permits NoWork SALC2 only with its superclass initialization
obligation satisfied. The embedding startup/definition caller must establish
that Object is already initialized or normally ensure it before publication.
NoWork must not be treated as permission to skip superclass initialization.
The source receipt records that precondition. Flags7 retain the strong relation
to the actual defining loader; the current VM profile does not implement Class
or loader unloading.

The source regression suite `tests/derived_captured_lambda_source.py` covers
fresh identities, layout/field preservation, source/loader/name/flags/ClassData
rejection, reference-only boundaries, constructor exclusion from NMTH, effective
nest/interface rows, full source inverse and old bank replay. Existing namespace,
members and bank source suites continue to run. An independent source replay
also compares retained actual templates with the committed API; it is not a new
Guest or native execution claim.

After definition, the original `InnerClassLambdaMetafactory.buildCallSite` calls
`Lookup.findConstructor`. General unresolved constructor REF8 symbolic
resolution remains a separate runtime gap. These metadata tables, native policy
fixtures and source tests do not establish constructor/SAM execution, complete
Main initialization or a client window.
