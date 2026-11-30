# Source-bound ordinary Special dispatch

`scripts/method-handle-special-dispatch-source.py` renders MIDP128 version2,
the version2 shape gate and the typed dispatch kernel. The seven explicit
bindings are BSPC, MHRM, the old MHRO owner, the intrinsic owner, MHCT, NIVK
and MHVR. It selects no source and performs no assembly or execution. The
version1 renderer and fragments remain available for their historical objects.

Static behavior and the existing-receiver constructor path retain their
original source algorithms. A constructor requires an exact void basic result
and uses its original holder initializer and raw constructor entry. It never
allocates a second receiver. Ordinary Special does not initialize its holder.
The original instance method and its callees retain their own Java behavior.

Ordinary Special requires a genuine old-owner Record128 whose source pointer
is an original NMTH144 row. The shared MHVR source query must authorize its
canonical REF7 flags, holder, declaration slot, original UID and index -2.
This domain covers source-canonical private/final methods and final holders;
it does not implement a new unresolved findSpecial lookup. Existing Java and
resolver access checks remain authoritative. Canonical Class reverse lookup
and full declared receiver/parameter/result reference checks preserve the
original loader and type identities.

The callable target must also match the immutable MHCT row. State1 uses the
original normal raw entry; state2 invokes its real source-provided pending
callback. Missing, native, abstract, CallerSensitive, unknown-RMN and
signature-unavailable targets stay rejected. A signature-specific RMN is not
reinterpreted as an ordinary method UID. Original Frame IDs, Java bodies,
normal method directories and SourceV receipts remain unchanged.

The signature domain has at most32 QWORD arguments including receiver and
trailing MemberName. Parameters use canonical L/I/J/F/D and results use
L/I/J/F/D/V. The exact target signature is basic-canonicalized and compared
with the entire intrinsic record key before execution. Floating values retain
the existing raw-entry bit convention; there is no boxing or widening.

Both owners remain leased through each call. Actual registered MHRO Scratch32
cells root references and reference results across callbacks. No allocation,
Java callback or lock was added to source authorization. The shared finally
path releases all scratch slots and both leases while preserving Context
pending/failure. No new managed root bank or application-domain authority is
introduced. A native component test is separate evidence from original Java
initialization, LambdaForm execution and complete Minecraft startup.

## Native and original Main observations

The same production object passed 25 groups and 47 normal-heap requests. The
cases include ordinary private/final/final-holder targets, L/I/J/F/D/V results,
mixed Basic/Special records, existing Static and constructor calls, exact
Context32 preservation, invalid receiver/result/source metadata, pending calls,
real GC and four OS threads. An ordinary instance call did not initialize its
holder; the constructor path initialized its holder once. The raw Java targets
in these fixtures are controlled ASM callbacks, not complete original Java
method execution. The permanent runner and input-validation interface are
documented in [the native test guide](METHOD_HANDLE_SPECIAL_DISPATCH_NATIVE_TESTS.md).

The 606 original-source image linked 305 objects, replacing only the typed
dispatch object on the 603 graph. Original metadata, Frame IDs, sixteen root
spans, all 534 batch CP bindings and native addenda were retained. The image
actually executed and exited naturally with code86, held monitors0, cleanup
error0 and cleanup flags7. Both strict resource parsers passed, and all observed
inputs remained unchanged. This whole image was not independently PE relinked.

The current pending diagnostic is row107226, original native UID41577,
`ClassLoader.defineClass0`. The catalogue's first-binding caller is provenance,
not an observed call stack. The actual definition bytes and flags still require
a bounded owned-process capture. Main class initialization, its method body,
the client window and worlds have not completed; these results do not claim
dynamic class-definition support or complete Minecraft startup.
