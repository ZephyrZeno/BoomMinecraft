# Unsafe.allocateInstance native tests

The normal Class/MHRO fixture executes the supplied allocation service object
through UAIP192. A canonical Class resolves only to a pointer inside the actual
RTYP Row40 span. The source LOUT controls payload and reference prefix; normal
Class initialization precedes allocation and no target constructor runs.

The frozen component evidence has29 groups/98 service calls. It covers fresh
zeroed reference/scalar fields, initialization order, typed primitive/interface/
abstract/array/Class errors, owner-domain joins, physical row/layout guards,
pending/opaque Context32, real GC inside initialization/name/exception callbacks,
real OOM and four OS threads. Both temporary Scratch pairs use the original
MHRO root bank; callback capture data is not a collector root.

Initializers, Class.getName and exception constructors are controlled ASM
callbacks. They do not establish original Java execution or exception message
fidelity. Null Class rejection is a defensive entry boundary; original JNI
resolve_non_null does not establish a Java null result. Array names are not
claimed equivalent to original external_name. Component success is not Main,
full allocation-in-game, or complete Minecraft startup acceptance.

Run the test with explicit `--production-candidate`,
`--production-verification`, `--fixture-verification`, and a fresh `--output`.
Add `--validate-inputs-only` for direct current ASM/object/library/DLL validation
without loading native code. Repeat `--prior-native-verification` to seal past
native receipts without replaying old SourceV or a parent image. Omit the
validation-only flag for native execution under an external90s owned timeout.
