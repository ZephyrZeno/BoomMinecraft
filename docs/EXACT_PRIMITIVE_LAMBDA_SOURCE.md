# Exact primitive Lambda source APIs

The three pure build APIs retain the checked source and assembly algorithms used
for the twenty original `Pattern` static Lambda sites. They allocate no IDs,
write no files and start no compiler or VM process.

| API | Responsibility |
| --- | --- |
| `scripts/normal-lambda-exact-primitive-source.py` | `primitive_site` checks original CP/Code/bootstrap, ordinary static access, annotations, loader/module identity and exact descriptor adaptation; `generated_class` serializes the checked Class; `capture_layout` derives ABI2 fields. |
| `scripts/verify-normal-lambda-exact-primitive-source.py` | `semantics` independently reconstructs constructor, factory and SAM instructions, typed local slots, original static target and result adaptation. |
| `scripts/normal-lambda-exact-primitive-assembly.py` | `body` and `module` render normal ASM and source-PC proofs; existing prefix items delegate to the earlier public/private renderer. |

The source/Classwriter supports exact `Z B C S I J F D` descriptors and reference
casts. `J` and `D` consume two JVM local slots. Boxing, unboxing and numeric
conversions are deferred. CallerSensitive and signature-polymorphic targets are
outside this ordinary-static source rule. Source selection and initialization
dependencies remain separate checks; an exported symbol alone does not prove
that a Java dependency is complete.

The added machine path admits only reference/int captures and exact SAM and
instantiated `(I)Z`, with a boolean implementation result. Other scalar shapes
are rejected by its entry guard. Prior public/private and boolean-capture paths
retain their own proofs. Generic helper code does not extend this machine domain.
Int fields use four-byte stores/loads and are excluded from the GC reference
prefix. References occupy eight-byte slots before aligned scalar groups; field
declaration and normal value-argv order remain unchanged.

Append callers must preserve old records, IDs, Class bytes and policies and supply
an explicit source-policy compatibility proof. The current V6 composition retains
all thirty earlier records and appends twenty sites, sixty methods and twenty-eight
fields: fifteen references and thirteen ints. Its original Class/Code selection
and initialization/default-method dependencies were freshly checked once. It
does not incorporate the separate BiPredicate source epoch or bulk candidate.
Replacing a loader or transforming an original Class invalidates these eligibility
facts and requires revalidation; arbitrary dynamic loading/unloading is unproved.

The actual CP1140 example is `Pattern.Single(I)BmpCharPredicate`, invoking original
static `lambda$Single$14(II)Z`. Its generated Class is 502 bytes, SHA256
`394273489775b1e32910abe58966a40cfa9de4b5077d2346a640a68bded2e083`.
The int capture is at offset zero, payload four bytes, reference prefix zero;
the generated SAM invokes the original target at PC6. These facts are derived
from the original and generated Class files, not encoded as Pattern-specific
business logic in the APIs. The normal class ensure and Java method envelope
remain in the ASM call path.

Publication replay reproduced all twenty contracts, Class bytes and independent
semantics, and the complete fifty-class ASM byte for byte. Full original COFF,
old-thirty prefix, actual SAM-PC and four-byte field instruction proofs retain
their existing machine lineage. Publication changed only module documentation
and `ROOT` location; every function/Class source text and AST remains identical
to its checked candidate. No SourceV, ML64, linker, JVM or game was rerun.

Evidence is retained under `.boom/exact-primitive-lambda-publication-v511-a`:
`publication-a/source-inverse.json`, `publication-check-a/verification.json` and
`publication-check-a/formal-installation.json`. The source proof is
`4f68e6c450a480d1ebefaaf5e688bc7ed16df341bbb5550f7bd3ce17f04f4590`;
the original complete-COFF proof is
`877aa9a70faa9f51b785fd25dde1f7638ba06dd7facb5c13f890ba8b2cb142cf`.
Ten source rejection cases, eight scalar Classwriter serialization cases and
eleven machine-domain rejection cases are recorded separately. The eight writer
cases establish no native support for those eight scalar domains. This API and
machine-source publication does not establish execution of all fifty sites or a
complete Minecraft startup.
