# Primitive Lambda runtime source API

`scripts/normal-lambda-primitive-runtime-source.py` projects the same ten runtime
metadata roles as the existing reference-capture tool. Its pure entry point is
`project_units(sources, prefix, aggregate, current_units, dispatch_selection,
diagnostic_catalogue) -> (plans, model)`, followed by `render(plans)`.

The source view, current assembly/object references, original dispatch selection
and actual linked diagnostic catalogue are explicit. Generated Class bytes and
the original field catalogue determine each field identity. Declaration order
and Type/Method/Field IDs are preserved. Object references occupy the contiguous
8-byte GC prefix; scalar fields follow in their naturally aligned storage:

| Descriptor | Field kind | Width | Reference flag |
| --- | ---: | ---: | ---: |
| object or array reference | 9 | 8 | 1 |
| `Z` | 1 | 1 | 0 |
| `I` | 5 | 4 | 0 |

The previous own-private rule remains the gate for captured `Z`. The separate
exact-primitive static rule gates captured `I`; widening, narrowing, boxing and
other primitive capture metadata are not added here. A 4-byte `I` is never an OOP
or an 8-byte payload access. Reference ordering and scalar offsets are checked
against the raw generated Class declarations and the verified layout.

Source-policy admission is separate from this metadata API. The caller must
check the real versioned source proof and policy composition, original selected
Class/Code/init dependencies, actual parent unit graph, preserved prefix and
input epochs before using `project_units`. The inherited `project` and CLI
retain the original Lambda verifier path; `--help` is available, but that path
does not replace the explicit V6 proof gate. No V6 acceptance is inferred from
the existence of a primitive field renderer.

The completed 30-to50 candidate used this exact function/class source with only
the module description changed for publication. It appended 20 generated
Classes, 60 Frame rows and 28 fields: 15 references and 13 integers. Independent
actual-COFF checks confirmed Field64/FMAP widths and flags, runtime layouts,
13 dispatch tables, and the complete original30 metadata prefix. The observed
Pattern `CP1140` Class has an `I` capture at offset0, payload4 and reference0.
The physical capacities are 109995 types, 193880 fields, 1026565 UTF16 name units
and 190 field pages.

Publication verification imports the installed module and checks its root
lookup and CLI help. A complete source inverse and exact function/class source
and AST comparison bind it to the algorithm that produced the original source
projection. The Class policy, actual/canonical complete COFF and independent
physical receipts remain separately pinned evidence. The publication does not
repeat projection or claim an independent renderer test using saved ASM as its
own input. No Sources constructor, SourceV, ML64 or new ASM copy is needed.

This source publication does not register a provider, change the protected tool
set or establish full Minecraft startup. Other namespace consumers, complete
entry/root integration, whole-image verification and actual behavior remain
separate requirements. The old formal reference-only API is unchanged.
