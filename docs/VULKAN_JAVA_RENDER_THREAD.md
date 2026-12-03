# Original client render-thread identity slice

The new ASM query compares the current attached **Java Thread oop** with the
reference read from an explicitly bound original static QWORD cell. It uses
`boom_threads_current`, whose current FLS record must belong to the supplied
registry, followed by same-heap, complete-layout and exact Thread TYPE checks.
It does not compare Windows thread IDs or invoke a callback that supplies true.

The component is a composable identity kernel, not a replacement Java entry.
The client Source epoch/input fingerprint is `b3f1a34097ddbff273a5e504066309fb8e2afe17a65d74a159a47350f4913fef`;
the canonical namespace digest is `a38a63547b853f48c1984dab955732903e75e6b5bb6bb44d9db1303fbfc2123a`.
Type capacity is123645. These distinct identities and all offsets come from the
locked1.21.1 client inputs; a server heap or server field layout is not admitted.

## Original methods and static cell

The complete original RenderSystem Class is26319B, SHA256
`9cc9c832a9d4b5aa71515a31583853f6b9e9ffc0f4258bd1d7568bb7178325dc`.
The Source producer reparses the original client JAR and verifies the entire
Code of each method, its declaration slot, UID and symbolic member operands.

|Original declaration|UID / Code bytes|Original behavior|
|---|---|---|
|initRenderThread|232312 /23|Reject existing renderThread; call Thread.currentThread; PUTSTATIC renderThread|
|isOnRenderThread|232313 /15|Call Thread.currentThread, GETSTATIC renderThread, compare Java references|
|assertOnRenderThread|232316 /11|Query identity; on false constructThreadException and ATHROW|
|constructThreadException|232317 /10|Construct the original IllegalStateException with its original message|
|getShaderColor|232376 /7|Assert the render thread, then read the original shaderColor reference|
|Thread.currentThread|44098 /native|Original bootstrap Thread CID4708, declaration slot9/access0x109|

RenderSystem CID27944 declaration slot4 is private static
`renderThread:Ljava/lang/Thread;`, symbol `boom_s27944_4`. It is a reference cell,
not an instance FMAP offset. Its position is62484 in the original120673-cell
`boom_batch_class_roots`; shaderColor is separately at62496. The producer
rechecks the full static bank and derives these positions from its declarations.
The complete original Thread layout is145B/ref14/20 instance fields, independently
packed from the original Class. The producer compares its entire field/width/
offset inventory with the locked `layouts.jsonl` candidate, then checks aggregate
payload/reference-prefix values and Class/TYPE identity against TYPE/RTYP.
No Thread FMAP is invoked or independently machine-admitted. The finite query
accepts exact platform Thread only.

## Binding and composition

`boom_vulkan_java_render_thread_is_current_v1(Context32*)` returns1 for identity
and0 for a healthy mismatch, including a **bound cell whose value is null**.
Incoming kind or full pending QWORD is preserved. Missing heap, registry,
static-cell address or current attachment reports kind20. Invalid metadata,
foreign oops and wrong exact Thread type report kind7. A result requires a clean
full Context; this kernel does not perform the original assert exception path.

The heap, registry and static-cell-address bindings all start zero. The third
binding points to the original QWORD cell itself; it is not a copied Thread oop.
A future production owner must supply the actual client VM bootstrap and
registry for that heap, execute the original Thread construction and
RenderSystem class initialization/initRenderThread, and register/merge the
actual static/thread roots. The existing `boom_vm_thread_bootstrap` service
accepts original Java constructor entries; those client AOT entries and the
production root span are not supplied by this component. The owner must also
serialize static/binding writes, GC and teardown against the observation.

Future getter composition must preserve the original assert's exception
construction/ATHROW and then read the actual `boom_s27944_19`. The existing color
reader can consume the resulting float[4]. This slice does not initialize a
class, write a Java field, admit a shader registry/root lease, draw UI or invoke
Vulkan/GPU. The production client bindings remain unprovided.

## Validation and reproduction

The Source receipt is `.boom/vulkan-java-render-thread-v721-a/source-a/verification.json`
(13341B, SHA256 `4855380bc5fbad4e02e63f5bbe73645f893e1f56106e944f4bfd94c7e56efc6a`).
Source tests pass4 groups/6 concrete rejected mutations, receipt
`source-tests-a.json` (12741B, `d9c6e876cabcb730a4d140f222355db9ef5951b38602afa5858856395f319cdb`).

One actual2ML/1LINK cohort passes complete actual/canonical nondebug COFF,
typed relocations, section permissions, initial data and actual whole-object PE
materialization: `machine-a/verification.json` (64234B,
`54e6106fef3881d2e58d0f249b095748e919e8cafbd1113e090c0bd147d67bcc`).
The DLL has7 exact public symbols,4 actual runtime imports and1 FRAME.

The isolated CPU fixture naturally exits0 and passes7 groups/29 actual ASM
queries: `native-a.json` (52205B,
`bd0f3d89f0035f6d30d4f41c0f97bb8861a8f6b07251e4111ed84c44b5ce65d6`).
It allocates complete Thread objects in the real ASM heap and attaches them
through the actual registry/FLS, including a real second host thread. Its
comparison cell is a controlled native QWORD, **not the original Java static**.
This tests the VM's pre-constructor identity primitive; Thread constructors,
RenderSystem initialization, the original assert/getter and a production root
scope are not executed. No Java payload is written. The worker is joined and
detached, all registry records are removed, registry destruction returns0, and
both heap destructions succeed. Provider-global FLS/module lifetime handles
are not independently counted; the fixture process exits normally.

Prepare Source with explicit original client Thread.class (its sibling
Object.class is also verified), then invoke the Source test and build driver:

```text
python scripts/vulkan_java_render_thread_source.py --thread-class <client-java.base/java/lang/Thread.class> --output .boom/<fresh-source>
python tests/vulkan_java_render_thread_source.py --source-verification .boom/<fresh-source>/verification.json --receipt .boom/<fresh-source-tests>.json
python scripts/vulkan_java_render_thread_build.py --source-verification .boom/<fresh-source>/verification.json --output .boom/<fresh-machine>
```

The build driver defaults to an immutable plan. `--plan <plan.json>
--plan-sha256 <exact-SHA> --execute-root` performs the pair and one local LINK;
`--verify-existing` rechecks the completed pair/PE without spawning or changing
its receipt. CPU execution is explicit through
`tests/vulkan_java_render_thread_native.py --execute-root-native
--machine-verification <verification.json> --receipt .boom/<fresh-native>.json`.
Neither validation path runs a JVM, opens a window, uses an account or invokes
GPU work. These results do not establish full original-client startup.
