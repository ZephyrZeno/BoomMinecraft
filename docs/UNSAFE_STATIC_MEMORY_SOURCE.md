# Source-bound static Unsafe directory

`scripts/unsafe-static-memory-source.py` is a pure build-time library for a
separate UFST128/1 readonly directory. It does not select Java Code, initialize a
Class, allocate storage, register roots, or modify the original UFMP Field64
pages. Native execution is implemented by the separate ASM provider.

Call `project(rows, type_capacity=..., field_capacity=..., root_cells=...,
source_sha256=...)` with already verified original static-storage facts. Each row
identifies the original FieldID, declaring holder/slot, kind, width, reference
flag, access, existing `boom_s<holder>_<slot>` symbol and existing registered root
index for references. Original Field64 flags must remain static2/reference3 and
the original instance-address function must remain zero.

The caller must independently establish the rows' original Class/field identity,
actual unique writable storage ownership, and reference membership in the real
registered ordinary root bank. This library checks their local shape and exact
identities; it does not authenticate arbitrary host pointers or replace the
original source/storage proof. Namespace capacities must be read from the actual
graph's UFMP and the root count from its existing bank, not copied from an older
source epoch. A new selection/image requires a new projection and proof.

`directory_assembly(model)` returns a data-only MASM module with exports
`boom_unsafe_static_pool` and `boom_unsafe_static_rows`. It imports the original
UFMP, JCLS, RTYP, heap cell, ordinary root bank/count, actual static cells and
original Field64 pages. `service_assembly(kernel)` wraps an explicit complete LF
ASM fragment; it does not silently obtain or compile an implementation.

The UFST128 header is D0 magic `0x54534655`, D4 ABI1, D8 bytes128, D12 original
field capacity; Q16 UFMP, Q24 sorted Row48 array, Q32 ordinary root bank, Q40 root
count symbol, Q48 JCLS, Q56 RTYP, Q64 heap cell; D72 binding count, D76 rowBytes48,
D80 type capacity, D84 ordinary root cells, D88/D92 zero. Bytes96..127 contain all
32 actual selected-source SHA256 bytes in their original order.

Each Row48 is D0 FieldID, D4 holder, D8 declared slot, D12 kind, D16 width,
D20 reference boolean; Q24 actual static storage; D32 registered root index or
`0xffffffff` for scalars, D36 original access; Q40 exact original Field64 pointer.
The original Field64 pointer uses `page<FieldID//1024> + (FieldID%1024)*64`.
No instance callback is fabricated for a static field.

Runtime admission must verify the canonical Class mirror of the exact declaring
holder. Reference storage must equal the registered bank plus rootIndex*8;
unbound statics remain rejected. Load/store/volatile/CAS semantics and valid
cookies are separate native-provider obligations. There is no represented-Class
initialization or Java callback in this memory path. The existing explicit,
quiescent GC boundary remains; concurrent collection is not implemented here.

The current actual572/f967 preparation contains 28,269 bindings: 19,569 existing
reference cells and 8,700 scalar cells, with 63,882 original statics still unbound.
Actual UFMP dimensions are 111,815 types, 194,951 fields, 1,028,707 UTF16 name units
and 191 pages; the existing ordinary bank contains 29,319 cells. These are
fixed-image evidence values rather than API constants. The readonly directory
uses 1,357,040 bytes, no executable code or new roots. Complete actual/canonical
COFF and all 28,269 rows/56,545 named relocations were checked separately.

`tests/unsafe_static_memory_source.py` uses small metadata fixtures to exercise
identity/order, original flags, widths, storage symbols, root requirements and
source/namespace guards. Such fixtures do not prove original Java initialization,
runtime memory behavior, a complete MethodHandle, or a Minecraft startup.

`route_typed_memory(assembly_text, original_service=..., static_service=...)`
retargets an explicit previously verified native facade. It requires exactly one
PROC import and exclusively tail-JMP references, derives their count from the
input, and verifies a complete source inverse. Two additional source tests cover
unchanged wrapper names/bytes and rejection of ambiguous imports, calls or names.
Calling convention, original Frame and actual linked ownership remain separate
proof obligations. The actual current facade contains 26 such memory tail calls;
no MethodUID count or business name is hardcoded by this transform. See the
[provider notes](UNSAFE_STATIC_MEMORY_PROVIDER.md) for the DLL delegate boundary.
