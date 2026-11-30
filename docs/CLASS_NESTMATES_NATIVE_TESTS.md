# Nestmates component tests

`tests/class_nestmates_native.py` contains the complete native fixture and 28
case groups. It imports the existing formal constructor-resolution fixture and
loads no executable helper from ignored build directories. Managed fields are
created by ASM runtime/builders; Python supplies native VM metadata and reads
results. `tests/fixtures/class_nestmates.asm` is the complete byte-exact source
of the tested additional fixture object.

The CLI requires explicit `--production-candidate`,
`--production-verification`, `--fixture-verification` and `--output` paths.
Repeat `--native-receipt` to validate prior receipts. `--validate-inputs-only`
checks direct production objects, source/fixture bytes, actual linked inputs,
runtime and closed native receipts without native calls, assembly or game
execution. Without that flag it runs the complete matrix on fresh DLL/heap
instances and closes every owner before destroying its heap.

The matrix uses canonical mirrors with the observed IDs 111959/52041,
loader/module 2/44, runtime package 975 and effective nest host 52041. It checks
true/false relations, Object's class1 root marker and interface kind2, complete
and unknown nests, malformed hosts/types, loader/package and pointer-domain
joins, canonical reverse identity, left-before-right failure order, pending and
opaque Context preservation, no allocation/initialization/root publication,
repeated reads and four OS threads.

NULL, primitive and array cases check finite defensive rejection outside the
original raw JNI contract. They do not replace public Class wrapper semantics.
Status2/incomplete nests remain unsupported; the tests do not assert original
nest-resolution error fallback or VM-error materialization.

Both frozen production objects execute: the service and original standard
native façade/raw leaf. The façade's Reflection initializer and Trace observers
are explicit controlled ASM callbacks. Their counters verify the native ABI,
ordinary declaring-Class ensure and enter/leave protocol, while
`original_Java_Reflection_initializer_executed` and
`original_Trace_runtime_executed` remain false. Actual game admission requires
the enclosing native Frame/metadata/diagnostic overlay and a separate run.
