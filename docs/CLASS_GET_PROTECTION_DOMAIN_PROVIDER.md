# Class native protection-domain entry

`scripts/class-get-protection-domain-source.py` projects the original private
instance native `java.lang.Class.getProtectionDomain0()` and emits only its
standard traced facade and raw native leaf. The Class receiver is `argv[0]`;
the leaf passes operation zero to the existing
`boom_class_protection_domain_service` and `boom_class_protection_domain_pool`.
The original native declaration remains Code0 and keeps its original Frame32.
It does not become a Java method or a reflected callable Java body.

The shared service and its source contract are documented in
[Class protection-domain native](CLASS_PROTECTION_DOMAIN_NATIVE.md). It checks
the canonical normal Class mirror, reverse index and source namespace. Primitive,
void and all array mirrors return native null. Ordinary classes and interfaces
use the existing ABI3 Access host alias, shared lock, bound state and registered
domain root. An unbound or malformed ordinary entry remains builtin7.

The shared CLPD64 pool has no fixed Class-count literal. It points at the current
JCLS and Access pools, whose full type capacities must agree. Generated and hidden
classes follow their actual source-bound host/lookup aliases. Bootstrap lookup
hosts can have a trusted null domain; application hosts keep their published
nonnull domain. This entry neither treats every hidden class as null nor creates
an extra protection domain, pool, alias, root or publisher.

Only the native facade is added to the linked graph. The existing shared query
service is reused; its Access checks and locks are unchanged. The facade uses
the original Class/Trace adapter and initializes only its native declaring Class
as required by that standard adapter. It does not initialize the Class represented
by the receiver, read/write the mirror's PD field, or implement the public Java
`Class.getProtectionDomain()` all-permissions fallback. Original Java Code and
native/reflection availability metadata stay separate.

Source guards run with:

```powershell
D:/Dev/Python312/python.exe tests/class_get_protection_domain_source.py
```

`tests/class_get_protection_domain_native.py` accepts explicit `--candidate`,
`--verification`, `--shared-candidate`, `--shared-verification`,
`--fixture-object`, `--runtime-library`, `--runtime-dll` and fresh `--output`
paths. `--validate-inputs-only` checks the complete production COFF pairs,
whole facade source and candidate identities without loading a DLL. Normal
execution reuses both production objects, assembles only unexecuted link data
for the facade, compares the complete two fixture DLLs, then runs an isolated
native child with a 60-second limit.

The 17 native cases execute the original raw instance leaf. They use real ASM
Class load/typeid, heap and shared query code with controlled VM metadata:
canonical Class identity, primitive/void/array null, trusted bootstrap null,
nonnull application domains, generated host aliases, malformed/unbound entries,
full pending Context preservation, existing shared-lock ordering, four real OS
threads and queries with no allocation or root mutation. The standard traced
facade is linked and source/COFF verified; this fixture does not execute it.
The public Java wrapper, original PD constructors and complete game startup
remain outside this fixture. Whole-image integration and its exact native
diagnostic supersession are a separate admission step.
