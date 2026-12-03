# RenderSystem initialization Lambda Source

The original client RenderSystem class initializer UID232460 requires three
zero-capture Lambda factories at PC41/59/77, CP976/983/987. The new bounded
Source/ASM backend supports their actual SAM shape: an IntConsumer reference,
an int argument and a void result. This removes a compiler-source gap on the
path to the original renderer initializer; it does not execute that initializer.

The producer reparses the locked original Class/BootstrapMethods and joins the
existing client candidate COFF owners. It emits three ordinary Classes of
517/573/573 bytes and nine methods, no capture fields. The original clinit Code
and COFF are unchanged. The REF9 case uses the actual IntConsumer dispatch
recipe; it never directly calls abstract method71115. The two REF6 cases retain
the original private static normal entries232459 and232458.

Generated metadata identities begin at types123645..123647 and methods601772..
601780. They are an extension plan, not a currently selected client namespace.
The ASM contains local TYPE/layout/CLAS/initializer records, failure cells,
method bodies and three binding shims. Global RTYP/JCLS/name/mirror rows,
frames/GC maps, SAM/MHCT/NMTH, nest/access, CP/ROM and actual root registration
still need composition. The real client heap/registry, original static roots,
getter execution, Vulkan calls and game image are not admitted by this output.

The four formal tools are `normal-lambda-ref-int-void-source.py`,
`normal-lambda-ref-int-void-assembly.py`, `vulkan_render_system_lambda_source.py`
and `tests/vulkan_render_system_lambda_source.py`. The new signature adapter
reuses existing exact primitive serialization and full Context guards without
widening the prior machine-domain guards.

Source-D passes six groups/14 rejection cases and complete original-input to
whole-TU replay. The final TU has35 unique PUBLIC names,24 matched PROCs and12
FRAMEs. Duplicate shims/PUBLIC declarations and mismatched ENDP are rejected;
the superseded intermediate output with duplicate shims is retained locally.
Root independently replayed the final Source and all input references. No ML,
LINK, Native, JVM, window or GPU operation was run for this component.

| Ignored evidence | SHA256 |
| --- | --- |
| `.boom/vulkan-render-system-lambda-v723-a/source-d/verification.json` | `818e388b288552e98eaf077f3aba83d796dc049050928b8cf51a32da6a058a9d` |
| `.boom/vulkan-render-system-lambda-v723-a/source-d/source-tests.json` | `a52ab7541d2d75bf3402d3f6121a90bf0d2486885f8f91a2b68ece7662fd4423` |
| `.boom/vulkan-render-system-lambda-v723-a/handoff-d.json` | `96e7ba0dc846da71cf593877a56ae1a7b664b733cae1f1911f0b84e3c8ba8da9` |

This source currently requires the retained client-v109-b candidates. The local
cleanup policy must preserve those live inputs until a separately verified
retention/relocation replaces them. Generated Classes/ASM and original archives
remain ignored; only the reusable tools and tests are committed.
