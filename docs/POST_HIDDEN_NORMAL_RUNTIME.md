# Ordinary Lambda execution metadata after hidden classes

The actual374 development image adds the original ProviderUtil CP43 ordinary
Lambda to the namespace after the existing hidden-class reservations. It keeps
the1870 ordinary generated classes,184 HCD slots and23 HCD templates. The new
ordinary Class is111999, with constructor/capture/SAM UIDs536815..536817 and
one reference field195135. Its real generated Classfile is670 bytes.

This is a Source-owned normal Lambda, not another HCD template or a captured
ClassLoader definition. The original ProviderUtil Class has two instructions
sharing CP43: constructor510913/PC31 and loadProviders510916/PC28. One factory
implements both. It captures Collection, casts the erased argument to Provider,
uses the source-selected Collection.add interface thunk and discards its boolean
result for Consumer.accept. The Class/Code provenance and both PCs stay explicit.

## Global namespace and roots

The global capacities are112000 types,536818 methods and195136 fields. Runtime
type-map rows increase to106114. UFMP field-name units increase by two for `c0`;
the separate runtime Class name is84 UTF16 units. Those two name arenas are not
interchangeable.

The new failure cell is a separately defined, writable, initially zero8B root
named `boom_lambda_failure_root111999`. It is not presumed contiguous with the
old1870-cell normal bank. The complete root snapshot changes35→36 spans and the
entry's selected snapshot changes25→26 spans,32292→32293 cells. Its frame grows
616→632 bytes. All previous extra root spans retain their identities and order.

[Pool ABI6](HIDDEN_CLASS_SPARSE_SLOTS.md) separates the global capacity from the
HCD slot count. Its readonly explicit184-ID map excludes111999; Bank ABI5 and
the existing policies, template bytes, Class roots and definition identities
remain unchanged. No new capture or HCD reservation is fabricated.

## Actual assembly and linked image

| Component | Actual/canonical ASM pairs |
| --- | ---: |
| New Class/Code/definition | 1 |
| Runtime metadata | 19 |
| Member and constant-pool directories | 6 |
| Coupled field, access and signature metadata | 5 |
| Inline signature and normalization consumers | 3 |
| Entry roots and remaining diagnostics | 2 |
| HCD6 kernel and bank | 2 |

Root completed76 production ML invocations for38 pairs. The actual composition
replaces37 old ASM metadata objects and one readonly constant-pool ROM, then
adds one new Code object:374 objects,99 metadata roles and36 root spans. The
38 pairs have complete nondebug COFF checks; the linked PE additionally passed
the independent39-object bytes, named-relocation, BSS and unwind checks for the
38 current metadata units plus ROM.

The real ASM signature canonicalizer processed204 ABI1 calls covering188 unique
complete keys and one complete ABI2 normalization record at the new capacity.
The old protection-domain factory,70 domains,37856 bindings, runtime DLL,
environment, reflection/nest and StackWalker capabilities retain their existing
scope. This build claims no new complete SourceV or independent relink result.

The old diagnostic catalogue remains a historical inventory. Row5184's public
CP43 stop is retired; its19 bytes become dead NOP padding without moving other
code. A fulfillment overlay records the real Source-owned factory. Catalogue
presence alone therefore does not mean a stop is still linked.

## Original-entry observation

Root ran the independently admitted actual374 image once through the original
strict576-byte startup/resource observation protocol. It exited86 without a
timeout, with kind45057 and diagnostic row45377. System phase3 was called and
returned; Main initialized/called/returned remain0. Cleanup flags are7, cleanup
error0 and held monitors0. The strict resource parsers passed and the inputs
remained unchanged. Jimage pins3→0, leases2→0, and remaining files/maps are zero.

The old row5184 is no longer the current stop. Row45377 identifies an unselected
class-state dependency for `org/apache/logging/log4j/core/impl/Log4jProvider`
(Class51297). The original Class has no own fields or `<clinit>` and depends on
Provider51987. Its constructor505631 and Provider's Java initializer510584 are
already source-selected; its own SALC/initialization membership is missing.
A correct follow-up must preserve superclass initialization and class-failure
roots and update the constructor/init consumers. Replacing the stop with a
successful no-op would not implement the constructor path.

The retained Context116811/PC62 is MethodHandleAccessorFactory.slotCount's
Executable.getModifiers call. It is not first-writer evidence for row45377.
This run does not separately prove completion of the new normal factory,
constructor or SAM. The existing metadata explicitly retains that limitation.

The current image contains no graphics object. Vulkan components and the seven
compiled UI shader profiles have their own finite evidence. Original Java draw
adaptation, client window, full GUI, automatic start integration and world
startup remain incomplete. This initialization advance is not full game startup.

## Retained development artifacts

| Artifact | SHA256 |
| --- | --- |
| `.boom/post-hidden-normal-integration-v663-a/machine-manifest-b.json` | `88ea914c7fd837a3ac9b5756edcccb2b7dd556f9fbea061b592a2d2a8ca102f3` |
| `.boom/post-hidden-normal-components-review-v663-a/review-b.json` | `1bc5cfb94f1fafa9d6fe3023c72b02b3327d3144ea3cfe45eae375356004ecb2` |
| `.boom/post-hidden-normal-integration-v663-a/image-a/build.json` | `20d46d9f93373473262e2c913237ac19733f0f263a6aaff44307be44f8211fb6` |
| `.boom/post-hidden-normal-actual-graph-review-v663-a/admission-e/admission-a.json` | `712453fd571431eb8e9e2f7d678620f74d5c8160f8c18a917dea09230d3ab6f4` |
| `.boom/post-hidden-normal-integration-v663-a/run-a/execution.json` | `9e3f584dad89cb25f5d06914fadeda741a07809b93dddead875f82be824a0042` |
| `.boom/post-hidden-normal-natural-run-review-v663-a/review-a.json` | `a695c900be199fb75cb6cfa59522ec9bf42a87a8144143af6981a59312b89b30` |
| `.boom/post-hidden-normal-natural-run-review-v663-a/original-source-evidence-a.json` | `2882205fba041afff6c3ae8fd7c2b0f5a4fe47fbf2c0dd046ec557a0795f9123` |

The natural-run review reparsed all six binary reports and checked93 runtime
inputs, plus a bounded original Source join,137 direct inputs total. It did not
repeat the39-object PE review, execute another Guest or observe a first writer.
The Source join binds the actual374 selected-dispatch producer rather than the
older553 Source path retained in its history.

These are ignored artifacts. Earlier stale manifest A and reader/placement
failures remain at their original paths. No component, Source epoch or binary
was changed to turn those tool failures into a passing machine comparison.
