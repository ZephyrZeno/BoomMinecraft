# Typed MethodHandle intrinsic dispatch

`method-handle-intrinsic-dispatch-source.py` renders the immutable MIDP128 pool,
the pure shape gate and the typed Static/Special kernels. Its six explicit symbol
bindings refer to BSPC, MHRM, the old MHRO owner, the intrinsic owner, MHCT and
NIVK. It performs no source selection, assembly, initialization or execution.

The machine domain is at most 32 raw QWORD arguments, including the trailing
MemberName. Basic parameters are L/I/J/F/D; static results are L/I/J/F/D/V.
Special supports canonical REF7 constructors on an existing receiver and V
result. It neither allocates a receiver nor boxes, unboxes or wraps exceptions.
CallerSensitive targets, virtual/interface/native kinds and larger signatures
remain unprovided. The pure BasicSignature canonicalizer retains its own 255
slot domain; that domain does not imply typed-dispatch admission.

Static calls use the exact ordinary `boom_mUID` entry from MHCT; its original
Class initializer wrapper remains in force. Special takes the raw entry from
the selected CINV site. Arguments remain in declaration order. Java references
are published through the old registered MHRO Scratch32 cells before callbacks;
native-stack copies are not GC roots. Both owners stay admitted through calls,
and all per-call tokens and leases leave through finally even with pending.
Context32 incoming pending and callback failure are preserved, including opaque
data. No extra managed bank or Java field is introduced by these kernels.

The intrinsic owner opens after the old owner and closes before it. Its managed
root-array lifetime and close protocol are part of the separate owner API.
This kernel exports `boom_mhn_intrinsic_invoke` as an explicit integration seam;
the compiler/LambdaForm typed invocation path is not connected merely by linking
the resolver, VMInfo or this component.

`tests/method_handle_intrinsic_dispatch_native.py` imports the installed formal
owner Fixture and takes explicit production candidate/proof, fixture proof,
runtime DLL and fixture DLL inputs. `--validate-inputs-only` performs direct
artifact/source replay checks without DLL loading or native execution. Native
execution requires an external owned 120-second process bound. Every case uses
a fresh small DLL and closes the actual owners, heap and Trace TLS.

The 13 groups/55 requests cover L/I/J/F/D raw bits, original compiled
Objects.nonNull entry/body, existing-receiver constructor argument order,
incoming/callback pending, concrete reference checks, signature/epoch/record
boundaries, four real OS threads, two real callback collections and partial-root
capacity failure cleanup. The original Java function runs with controlled
Class/Trace metadata. Full original Objects initialization, compiler invocation
integration and whole-game startup remain outside this fixture's evidence.

The fixture MASM is in `tests/fixtures/mhn_intrinsic_dispatch.asm`. The runtime
kernels and fixture source replay the already-tested actual/canonical objects;
publication changes source locations and wrappers and does not rerun native or
relabel historical source verification. No historical SourceV input graph is
recursively revalidated by the permanent native test.
