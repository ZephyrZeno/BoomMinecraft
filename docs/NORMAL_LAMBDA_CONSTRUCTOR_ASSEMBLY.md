# Public noarg constructor Lambda ASM API

[`normal-lambda-constructor-assembly.py`](../scripts/normal-lambda-constructor-assembly.py)
renders source-admitted public concrete noarg REF8 implementations. Its pure
`body(generated, sources)` and `module(manifest, sources, bindings, prefix)`
return normal ASM and source-inverse proofs, allocate no IDs, write no outputs
and start no process. Source eligibility, original Class/Code selection,
annotations, module/loader access and prefix/epoch compatibility remain separate
proof obligations. General constructors with arguments and nonpublic targets
are outside this domain.

The actual generated SAM is `new; dup; invokespecial; areturn`: new at PC0,
constructor invocation at PC4 and reference return at PC7. The ASM ensures the
original target Class and allocates with its genuine inherited layout at PC0.
It passes the fresh object as constructor argv[0], calls the original normal
Java constructor entry at PC4, and preserves the object in nonvolatile r14
across the void constructor return. It returns that reference rather than the
constructor's RAX. Initialization, allocation and constructor errors follow the
existing Context/Frame ABI; an initial pending Context bypasses these operations.
No Java business body or replacement allocator is supplied.

The function object and its result have different layouts. The checked
`Strings` Supplier has no captures and a zero-byte Lambda payload. Its SAM
constructs a real StringBuilder using original `boom_layout4683`: payload14,
reference prefix1 and four fields inherited from AbstractStringBuilder4450:
value `[B` at0, count I at8, coder B at12, maybeLatin1 Z at13. These are actual
parent COFF/RTYP facts, not layout constants encoded in the generic API.

Factory execution does not explicitly initialize, allocate or construct the
target. Existing Object/LambdaMetafactory/functional-interface/generated-Class
initialization rules remain intact. The renderer preserves the original normal
closure constructor/factory/type/initializer template and replaces only its SAM,
with a complete inverse. Prefix composition delegates to the maintained bulk
static renderer; its supplied prefix identifies the original mixed region with
`preserved_prefix_classes`. This is not an unrestricted recursive version merger.

The current source composition preserves the complete1846 prefix and adds17
constructors,51 methods and no fields. The real provider image is independently
verified50;1846 is source/machine-prefix evidence, not an invented linked parent.
The new caller passed complete actual/canonical COFF comparison, both prefixes,
all17 native pending/error/PC/receiver/result paths and unique original
entry/body/Class/layout/RTYP providers for13 distinct constructors. This is
caller validation, not execution of every site or complete Minecraft startup.

Publication changes only documentation and ROOT location. All function/Class
source text and AST remain identical. Replay reproduces all1863 method proofs
and complete actual/canonical ASM, SHA256
`9b540ca0bf1e4ee46f977a1ab7f1009663cd220930e28d3ac33759a257893913`.
Existing complete-COFF proof is
`17eb0ad06364e26b08d1525f1ab0fcf4e57016870f18f2f1be4873f279e41d69`.
Publication reruns no Sources constructor, SourceV, ML64, linker, JVM or game.
Final Frame/JCLS/name/root graph, lifecycle, GC and runtime behavior require
their own validation. Loader replacement or Class transformation invalidates
the source facts. Publication and inverse receipts remain under
`.boom/constructor-api-publication-v529-a`; temporary coordinators are excluded
from the maintained API.
