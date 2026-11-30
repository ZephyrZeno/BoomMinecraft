# Source-bound Unsafe allocation directory

`scripts/unsafe-allocation-source.py` is the pure source/data API for UAIP192/1.
It creates immutable references to existing VM metadata. Executable allocation
behavior belongs to `native/providers/unsafe_allocate_instance.asm.inc` and its
separate runtime-source API and native tests.

`runtime_rows(text, row_count=..., type_capacity=..., rows_symbol=...)` parses the
entire existing Row40 source span. Each original tag, TypeDesc, TypeID, kind,
payload size, reference prefix and array shift is preserved. A partial, duplicate
or malformed source span is rejected. The original RTYP rows are not rewritten.

`project(rows, ...)` requires an explicit frozen ABI, canonical type capacity,
epoch and namespace, every pool pointer, the four original Class identities and
the known missing-layout IDs. The output is a dense TypeID index. Only normal
object-kind0 rows receive an offset into the existing `boom_batch_runtime_rows`;
arrays, primitive types, holes and unavailable layouts remain zero. Row ordinals
are physical directory positions, not MethodUIDs or constructor ordinals.

`assembly(model)` renders the UAIP192 pool and QWORD pointer index in `.const`.
It does not create a LOUT, Class, initializer, field map, method, root or ready
state. Existing JCFG32 flags, canonical JCLS mirrors/reverse index, InitMap16,
RTYP2, heap cell and MHRO scratch roots remain external bindings. Source readers,
original-Java selected entry/body facts, actual symbol ownership and all
referenced metadata lifetimes are the producer's explicit proof obligations.

The runtime must check instantiability before initialization, initialize through
the original normal descriptor or genuine pending initializer, and allocate
with the actual LOUT through `boom_object_new`. No constructor is invoked on the
success path and no default constructor is required. Original Java constructors
in the pool construct only error exceptions. Their UIDs are never allocation
identities. `java.lang.Class` has a distinct IllegalAccessException boundary;
abstract/interface/primitive/array rejection uses InstantiationException.

Policy1 binds the pinned OpenJDK21 `RegisterFinalizersAtInit=true` default.
Allocation therefore does not register finalizers at this point. This is not a
claim that full finalization behavior or GC integration has been implemented.
Null Class is a defensive native rejection; JNI `resolve_non_null` alone does
not establish a Java null-Class specification. Array exception-message fidelity
against HotSpot `external_name` remains a separate boundary.

The first actual data candidate uses capacity111815 and 105929 existing RTYP
rows. Its 49724 nonzero index entries include 1870 generated classes; 62091 slots
remain zero. The complete old 104059-row prefix and all generated layouts were
joined to source. The independent COFF proof checks all 49741 ADDR64 relocations,
894712 read-only bytes, and every nonzero binding against the actual parent
Row40 LOUT/TypeDesc/ID/kind/payload/reference-prefix bytes. No code or root was
added by this object. The 57 concrete original layout gaps stay unavailable.

Native service/façade admission, diagnostic supersession, actual-image linking,
Java execution and vanilla Minecraft acceptance are separate proofs. The small
source tests run no native code, SourceV or guest VM.
