# Static reference/boolean capture Lambda lowering

The published assembly backend now accepts static Lambda implementations with
reference and boolean captures and reference SAM arguments/results. This adds a
descriptor family to the existing bytecode-to-assembly route. It does not
replace the original implementation with a native reimplementation.

`scripts/normal-lambda-ref-z-static-assembly.py` is a pure renderer API. The
original exact-primitive source reader supplies the eligibility contract and
generated Class. The renderer rechecks that contract against the original
input, independently verifies the generated Class, and emits x64 assembly.
It allocates no Java IDs, writes no files and invokes no assembler or JVM.
Other machine domains delegate to the published exact-primitive renderer.

## Admitted family and frame behavior

The new family requires REF6, at least one `Z` capture, and captures containing
only references or `Z`. SAM arguments, instantiated arguments and all three
result descriptors must be references. It does not admit arbitrary primitive
captures, REF7 normalization or replacement virtual bindings.

The constructor receiver plus captures must fit 16 QWORD argument cells. SAM
captures plus arguments must also fit 16 cells. The argument area is
`rsp+64..191`; first-error Context scratch occupies `192..223`, its flag is at
224, and Trace storage begins at 256. These checks reject overflow before
rendering. Boolean stores retain the original renderer's normalization and
one-byte storage; reference values retain all 64 bits.

The new wrappers check both Context kind and the complete pending-exception
QWORD at entry and after every classified Context-taking call. They preserve
the first Context32 across trace cleanup and decrement their own entered depth
once. A pending-only failure returns zero. The existing class-ensure internal
publication protocol, nested original Java code and Unsafe pending contracts
remain unchanged; this is a wrapper-boundary extension.

Method PCs come from each generated method's actual Class Code, including
generic local instructions and all capture loads/stores. Static implementation
calls target the original normal Java entry, so its initializer gate and
original implementation body remain in the call path.

## Original source case

The current original-entry case is Log4j `PluginCache.loadCacheFiles`, original
class 51185, CP150, opcode186, at UID504728/PC137. Its factory captures
`String, String, boolean, boolean, String` and returns `Function`. The original
private implementation is UID504730, `lambda$loadCacheFiles$1`, with 50 Code
bytes, SHA256
`384934944eb872348193c52de55408250c0577b4bba5c19cb8d4c7ddacaae760`.
Its PluginEntry construction and setters remain the original Java operations.

The derived ordinary class is 112009; methods are 536845..536847 and fields are
195138..195142. Capture payload size is 26 bytes, with three reference cells.
Fields retain declaration order while their offsets are `0,8,24,25,16`.
The class introduces one independent eight-byte strong failure root.

Boolean metadata has separate encodings: UFMP uses kind1/width1, the basic
signature pool uses sort2, and constructor-invocation Param16 uses kind0 with
a zero pointer. Reference constructor parameters use kind8 and their actual
TypeDesc pointers. The frozen runtime projection corrects both boolean rows;
it does not reuse a field kind or basic-signature sort as an invocation kind.

## Actual original-entry integration

Root linked one new 389-object image after the complete component review. It
replaces 40 metadata objects and the constant-pool ROM, adds one Code object,
and retains 347 parent objects. The graph has 114 metadata roles, 48 root
spans, 38 selected-provider spans and 48,688 selected-provider cells. Namespace
capacities are types112010, methods536848 and fields195143, with 106,124 RTYP
rows. Existing 184 HCD slots and 23 templates remain intact.

The 41 complete assembly pairs account for 82 successful ML invocations,
including the two successful entry objects reused after a verifier stopped.
The independent entry check explained five same-object CALL displacement
changes from a 27-byte snapshot growth; all eight unchanged entry functions'
other bytes, relocation semantics and unwind remain exact. The new snapshot
has FRAME824 and 48 spans. No successful entry compilation was repeated.

The actual 791,242,240-byte PE has 64,233 bounded exports. Independent review
materialized all 41 actual COFF units and the ROM once, checked their complete
nondebug bytes, permissions, BSS, typed relocations and unwind, and closed the
required retained private targets. Later Source/schema corrections reused that
physical checkpoint. The original runtime DLL and factory object remain the
admitted parent inputs. The current entry image contains no graphics object.

One strict accountless original `--help` entry run passed its resource parsers
and full before/after input boundary. It exited86/kind45057 at diagnostic
row107252, the original native declaration `ClassLoader.findLoadedClass0`
(UID41586). The previous PluginCache row5088 was crossed. System phase3 was
called and returned; Main initialization, call and return were all zero.
Cleanup flags were7, cleanup error0 and held monitors0. The retained
Context UID507885/PC0 is recorded separately from the diagnostic Source
binding; it is not used to infer the immediate caller.

This proves progression through the original initialization attempt. There is
no per-method execution witness for each new constructor/SAM, no completed
Main, client, world or full original startup, and no game performance result.

## Verification scope

The formal API produces the same complete 18,767-byte translation unit as the
actual assembled input, SHA256
`f725d893d0705268167143f3ea69bdec6c8e085d0ac2065d6166293e7c9b4af8`.
The actual/canonical object pair has four unwind functions. Its physical
eight-byte root storage was checked independently. Source and machine checks
alone do not prove the constructor, factory or SAM has executed.

`tests/normal_lambda_ref_z_static_assembly.py` accepts explicit SHA-pinned
source and lowering handoffs and an old-I fixture manifest. It checks the
complete translation unit, 65 emitted-CFG cases with explicit helper stubs,
18 Context call boundaries, six domain rejection cases, five marshal bounds,
30 PC/normal-entry checks with five rejection cases, and 20 unchanged old-I
bodies/proofs with golden hashes. Root replay passed with all 185 inputs
unchanged. These are Source/model tests; helper stubs do not establish behavior
inside the original Java implementation or on a live heap.

| Ignored receipt | SHA256 |
| --- | --- |
| `.boom/plugin-cache-lambda-review-v710-a/source-review-a/review.json` | `2248f60d383849f5d47b21be3973f1128f45e452212179341de1a5e79fdb5407` |
| `.boom/plugin-cache-lambda-review-v710-a/lowerer-review-a/review.json` | `32d503b89030ec27e210cc8fe8c768a81eb52765e5cb4749278ce3a147885adb` |
| `.boom/plugin-cache-lambda-integration-v711-a/Code-machine-a/verification.json` | `4c325ebe94cdbb6a02670bead17e42bd8da503d3adde6ba4e1e6d7741130e221` |
| `.boom/plugin-cache-lambda-integration-v711-a/formal-lowerer-tests-b.json` | `28d6c567d7baa030079144dd6148dbe21706249d7f2c545441eb1aa68c01a98c` |
| `.boom/plugin-cache-lambda-small-review-v711-a/runtime-source-b-review-a.json` | `9b63af3bf03169db04ff4764f5894f70792d96fd23e0fcdf3eeec2c4aa0ba5ba` |
| `.boom/plugin-cache-lambda-small-review-v711-a/components-review-a.json` | `62f808a2a3cc1cfd1a59c26ce4c27be77fee351ed09b1bbc29005e41376aadb0` |
| `.boom/plugin-cache-lambda-integration-v711-a/image-a/build.json` | `0c1ed7c4e21dd9c1bb6f740fd0f7b3ccff88a54de0fc14e45c01691f111e3b31` |
| `.boom/plugin-cache-lambda-integration-v711-a/actual-PE-d/admission-a.json` | `331bb44ca4d9c29e4c1bdf76ba0520ba882484242f35e80b6b92c78a7c150933` |
| `.boom/plugin-cache-lambda-integration-v711-a/run-a/execution.json` | `e38c6dd258d64133998ce90667c5dad2752708fad9d85a3bc9489779bfd0508e` |
| `.boom/plugin-cache-lambda-integration-v711-a/run-a/current-run-gate.json` | `e62c20b373df4664bce474fde3db14d16a4ec175f4fe3043b20225b30ff6fc16` |

The delivery renderer remains the [assembly Vulkan backend](VULKAN_RENDERER.md).
This Lambda work advances original initialization; it adds no graphics object
or OpenGL fallback to the game graph. Full client and world startup remain
unverified until the actual original execution reaches them.
