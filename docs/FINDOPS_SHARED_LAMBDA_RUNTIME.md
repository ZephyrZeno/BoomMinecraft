# FindOps shared Lambda integration

The actual386/root47 image appends two ordinary generated classes for original
`java/util/stream/FindOps$FindSink$OfRef` shared constant-pool sites. CP38 retains
both original `<clinit>` PCs11/38, and CP42 retains PCs16/43. The original
Class/Code and all previous global IDs remain unchanged. These classes do not
consume HCD slots: the184 slots and23 templates retain their existing identities.

CP38 implements Predicate through the original public `Optional.isPresent()Z`
normal entry. Its final-class lowering validates the original public/final
Class, source digest, loader/module and callsite type, and retains cast, null,
pending-exception and trace behavior. It does not invent a previously selected
virtual dispatch site or jump directly into the original method body.

CP42 implements a no-argument Supplier constructor reference. The source rule
retains the original package-access constructor and emits real class
initialization, allocation using the original layout, constructor invocation
and return of the allocated object. The constructor's void return register is
ignored. The new SAM checks Context.kind and the full pending QWORD at entry
and after its three Context-aware calls. Its stack-held object reference uses
the existing nonmoving, explicitly quiescent collector boundary; it is not a
new global root span or proof of automatic/concurrent frame-root collection.

The appended classes are112007/112008, with methods536839..536844 and no new
fields. Capacities are112009 types,536845 methods and195138 fields; RTYP has
106123 rows. Members, lexical metadata, constant pools and ROM, signature
consumers, the HCD global-capacity field and StackWalker metadata are updated
from the same namespace. Two actual independent8B failure cells extend the
selected directory35→37/cells48685→48687 and the full snapshot45→47. The existing
16384-cell StackWalker strong bank and quiescent close remain present.

Forty-one actual/canonical assembly pairs account for82 successful current ML
invocations; two earlier blocked CP42-B assembly invocations remain historical.
The current graph is344 retained objects+40 replacements+2 fresh objects=386,
with111 metadata roles and64199 bounded exports. The real assembly signature
canonicalizer processed204 ABI1 requests and one separate ABI2 normalization;
188 ABI1 keys and one ABI2 packet are covered by the actual consumer objects.

The original runtime DLL and factory bytes remain equal to the actual695
parent. All41 current COFF objects and the read-only ROM were independently
materialized into the actual PE, including bytes, named relocations,
permissions, BSS and unwind. The two obsolete diagnostic factory stubs are
retired; their historical catalogue rows are retained. Source production,
machine components, final manifest, PE and execution have separate receipts.

## Actual original-entry result

The strict accountless original `Main --help` entry exits86 with kind45057
(`0xB001`), diagnostic row810. System phase3 was called and returned; Main
initialized/called/returned remain0. Strict resources and input equality pass,
with cleanup flags7/error0/held monitors0. The old6108/6109 diagnostics are no
longer the current stop. This does not establish successful game startup or
individual successful executions of each new constructor/SAM.

Row810 identifies shared CP34 of original `jdk/internal/util/ByteArray`, whose
callsite is `VarHandle.get:([BI)I`. Both `getInt` UID117845 and `getFloat`
UID117846 use PC5 after loading the original INT handle. A shared stub and its
catalogue attribution do not identify which caller actually executed. Reported
Context UID507885/PC0 is retained context, not the direct caller. The original
VarHandle native has an erased Object-array descriptor; it must not replace
the callsite's actual signature.

The six execution reports contain no dedicated StackWalker callback, identity
root or Trace sample. Callback completion, presented GUI, a client window and
world startup remain unproven. No account session or desktop automation was
used. The Vulkan GUI component's independent GPU evidence is recorded in
[VULKAN_GUI_PIPELINE_RUNTIME.md](VULKAN_GUI_PIPELINE_RUNTIME.md).

## Evidence

- Build: `.boom/findops-batch-integration-v703-a/image-a/build.json`, SHA256 `ea69c09eccf19db15d18c49975bd6dd14d90ed1db027f177ccffc0706d833ec8`.
- Aggregate: `.boom/findops-batch-component-review-v703-a/review-a.json`, SHA256 `aa4cbb4ef13a2bd017ee7f3d3205ca6d39a7f164cfbde6149dd2d282b903bec4`.
- PE admission: `.boom/findops-batch-actual-graph-review-v703-a/admission-b/admission-a.json`, SHA256 `a3e1dd88785d443ce865036ee3ba87d1171c1b716e63e428ba6b1a0fa250e957`.
- Strict run: `.boom/findops-batch-integration-v703-a/run-a/execution.json`, SHA256 `fdec8b28dae9a7931c3edf9706a10cd071a3c236d7b6e0d33ce284332918f715`.
- Natural-run review: `.boom/findops-batch-natural-run-review-v704-a/review-a.json`, SHA256 `411dd50c72dc2a69f9ea23d2446835727b7e8475f6bb0915ba192018ccef2b33`.
- Original-source facts: `.boom/findops-batch-natural-run-review-v704-a/original-source-evidence-a.json`, SHA256 `097482779019ddce86c1d2a744f43189d7d43ccf0495da1f4bfbc4a4f37aeca3`.

Original inputs and generated metadata/objects remain ignored. The formal
lowering APIs and explicit mode0 domain are source interfaces; temporary graph
drivers and the entire upstream input/automatic-launch pipeline have not been
presented as a newly completed general compiler or launcher.
