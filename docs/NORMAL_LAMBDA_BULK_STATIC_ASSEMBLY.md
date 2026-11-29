# Static-reference Lambda SAM PC renderer

[`normal-lambda-bulk-static-assembly.py`](../scripts/normal-lambda-bulk-static-assembly.py)
is a pure build API over the original normal static-reference ASM template.
`body(generated, sources)` returns ASM and an exact source-PC inverse proof.
`module(manifest, sources, bindings, prefix_count)` delegates the supplied mixed
prefix to the existing public/private/primitive renderer before appending new
static items. It allocates no IDs, writes no outputs and starts no process.

New items require the original REF6 static rule, reference captures and SAM
arguments, a concrete original Java target and exact eight-byte reference fields
in declaration order. Source eligibility, annotations, loader/module access and
selection are external obligations. Prefix records, policies and proofs must
remain unchanged; relabelling a rule establishes no compatibility.

The original static template calculates a nominal SAM PC from five bytes per
capture; the actual Class uses four bytes for `aload_0; getfield`. The API reads
actual Class Code and corrects only new SAM Context/Frame PC literals for casts,
`invokestatic` and an optional result cast. Each edit reverses to the complete
original template. Constructor, factory, object layout, argument order, original
declaring-Class ensure and normal Java entry remain unchanged. No business
method or replacement dispatcher is introduced.

CallerSensitive is not generally admitted. The one checked direct-public-static
CS domain needs its separate source admission and identity evidence. Its actual
generated hidden SAM remains flags20, with bit64 clear; the caller Class is the
generated Class rather than a substituted lookupHost Class. Full Frame/JCLS,
name/root ownership and runtime acceptance remain final-graph obligations.
Class transformation or loader replacement invalidates source eligibility.

Publication changes only documentation and ordinary ROOT location. All function
and Class source text/AST, imports and global dependencies match the checked
renderer. Memory replay reproduces all 1846 method proofs, the full old-fifty
prefix and actual/canonical ASM, SHA256
`23bec20165c66a0f655763af996e6d8ef0470f79701e261d7df4edd888317ba0`.
Five inputs outside the renderer domain are rejected. Existing complete-COFF
proof `64a0a5fc19ffabfaa420dab5e6ca16a7109ec028e178f6561436e113a8eefa0a`
retains native PC/reference-field checks for every new site and machine-prefix
preservation. Source/CS admission remains external; publication reruns no Sources
constructor, SourceV, ML64, linker, JVM or game and establishes neither all-site
execution nor complete Minecraft startup.

Publication artifacts, full source inverse and replay receipt remain under
`.boom/bulk-static-api-publication-v522-a`. Temporary coordinators are not part
of the maintained API.
