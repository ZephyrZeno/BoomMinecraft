# Shared package constructor lambda Source

The Source API adds one finite shared-CP REF8 rule beside the unchanged shared
REF5/9 rule. It accepts a noncapturing,noarg,concrete package-visible constructor
of the exact original lookup host in the same loader,module and package.
Private,protected,public and foreign constructor domains remain deferred here.
The original handle is REF8 with descriptor`()V`;it is not relabelled REF5.

The generated SAM is real `new;dup;invokespecial <init>;areturn`. Owner Class
initialization belongs to SAM allocation. The original constructor must run
through its normal Java entry and propagate errors. The returned reference is
the new object,not the void constructor return. The factory does not explicitly
initialize,allocate or construct the target. These are Source obligations;
no ASM or runtime acceptance is supplied by this feature.

`normal-lambda-shared-constructor-source.py` provides `site`,
`verify_contract`,`generated_class`,complete shared occurrence/origin helpers
and the unchanged formal record metadata function with explicit dependencies.
Callers must verify original eligibility before consuming Class/record results.
`record` takes explicit IDs but neither allocates them nor writes a namespace.
`verify-normal-lambda-shared-constructor-source.py` independently parses all
generated methods/member references. The batch API adds only finite rule
dispatch;23 old batch functions retain their ASTs and the six changed Source
seams have a complete inverse. Existing5/9 contracts and bytes delegate unchanged.

The locked example is original Class7335 FindOps$FindSink$OfRef. CP38 retains
clinit UID73135 PCs11/38 and produces Predicate.test(Object)Z using original
Optional.isPresent()Z. CP42 retains PCs16/43 and produces Supplier.get()Object
using original constructor UID73132. Both PCs of each shared CP belong to one
factory/Class. Only CP38 was the observed diagnostic;CP42 is a later dependency.
Raw Class access48,InnerClasses reflection flags24,and constructor access0 are
recorded separately. No private privilege,effective nest or HCD identity is
invented by this package-constructor rule.

The original699 Source run passed39 cases including31 refusals. The formal and
candidate versions of the old14 controlled batch tests passed with identical
outcomes. The generated Class files are451 and464 bytes. Independent Source/
Class review is `.boom/findops-shared-lambda-review-v699-a/review-a.json`,SHA256
`86f236c7ede40586e034f94d2fd6e19b1f3231a06b9d68a286ee607b557aa79b`.
Source handoff is `.boom/findops-shared-lambda-source-v699-a/source-a/handoff.json`,
SHA256 `98e0ef950a6fe8ba7cad60ddb946ec3f0f6922fb734894479b76450c0bb78159`.

The explicit-input test CLI first validates those receipts,the complete tool
bytes and regenerated Class bytes. `--replay-original-source` also replays both
real source sites;`--run-source-regression` runs the preserved39-case suite.
Inherited39/31 and old14 outcomes are distinguished from newly executed checks.
No current namespace,ID allocation,runtime19,ASM,machine,Native,Guest or JVM work
is performed. Source results do not prove constructor/SAM execution or game startup.
