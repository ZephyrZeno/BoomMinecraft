The fixed-image static Unsafe provider uses a separate source-bound UFST128 directory.
It preserves every original Field64 row, cookie, static flag, address map and namespace
capacity. A binding requires actual selected writable storage and, for a reference,
that exact cell inside the already registered ordinary root bank. Missing original
storage stays unbound. The provider checks the canonical declaring Class mirror and
original Field64 before using a static address; it allocates no Java object, initializes
no represented class and adds no roots. Nonmatching domains delegate to the original
DLL memory service, including its original flags2 rejection.

The load/store/volatile/CAS operation and reference guards are mechanically retained
from java_unsafe_fields.asm. The source rule does not grant reflection access or permit
unrooted oop storage. GC remains explicitly quiescent. The current actual572 storage
inventory is 28,269 static cells (19,569 existing reference roots and 8,700 scalars),
with 63,882 original static declarations lacking selected storage. Directory machine,
provider machine, independent native fixture behavior and whole-image execution have
separate receipts; a directory or small native test is not game startup acceptance.


The reusable source API is scripts/unsafe-static-memory-source.py. Its original
project/directory_assembly/service_assembly functions are retained byte-for-byte;
route_typed_memory adds the native façade source transform. The caller supplies
an independently verified original façade source. Exactly one PROC import and
only tail-JMP references may be retargeted; the transform derives their count
from the input and checks a complete source inverse. It does not infer native
declarations or Frame/calling-convention authenticity from arbitrary source.

The original instance/array/owned-memory service remains the DLL delegate.
In particular, null base is distinct from a null Unsafe receiver: the original
DLL's VM-counter branch is preserved, so a reference operation with null base
remains kind20. No blanket null-to-NPE rule is added.
