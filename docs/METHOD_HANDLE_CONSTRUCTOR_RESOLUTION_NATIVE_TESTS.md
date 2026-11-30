# Constructor-resolution native regression fixture

`tests/method_handle_constructor_resolve_native.py` exercises the frozen
symbolic constructor resolver against real runtime heaps, canonical Class
mirrors, MethodType/Class[] objects, the existing MHCI constructor interner and
its original registered root bank. Python supplies VM metadata and reads managed
objects. ASM builders in `tests/fixtures/mhn_constructor_resolve.asm` perform
managed field initialization and Java reference-kind view changes.

The runner accepts explicit `--production-candidate`,
`--production-verification`, `--fixture-verification` and `--output` paths.
`--native-receipt` may be repeated. With `--validate-inputs-only`, it checks these
direct components, unchanged linked inputs and complete fixture ASM replay;
it does not rerun native code, assembly, old source verification or a game VM.
Without that flag it runs the one-group smoke and 31-group extended matrix on
fresh DLL instances. Every independent owner is terminally closed before its
heap is destroyed.

The matrix covers the observed REF8 request for private
`111959.<init>(Class4484, ClassLoader4496)V109944`, caller 52041 and lookup modes
95. It verifies canonical REF7/RMN reuse, Java REF7/REF8 views, the original
clone-style resolution sentinel, declared-only lookup, access before loader
constraints, source/domain rejection, speculative and typed errors, incoming
pending/opaque Context preservation, callback pending, actual heap OOM, owner
close while leased, and four OS threads sharing one canonical record.

A cold controlled RMN initializer runs the actual collector over registered
owner/JCLS/loader/module root banks. MemberName, its old MemberName sentinel,
MethodType, name, parameter Class[] and caller survive that callback. After the
resolver releases its input scratch, the temporary graph is collected while
the canonical RMN remains rooted. Native watch pointers are diagnostics and
are excluded from the collector's root input.

Typed-error rows use a controlled InternalError-layout constructor and distinct
fixture messages. Their successful materialized-throw protocol does not assert
execution of the original JDK exception constructors or exact original exception
classes. The old Basic resolver delegate is an explicit unchanged-Context
sentinel, so those cases validate forwarding and original R8 preservation.

The VMInfo cases reuse a separately frozen executable/unwind-equivalent object
with fixture-supplied MHRM metadata. They execute fresh arrays/Long(-2) and keep
the same MemberName/RMN across views. The direct validator requires its source
equivalence proof and records that the original production ROM was replaced.
No constructor receiver allocation, original Java constructor/SAM execution,
or whole-game success follows from these component cases.
