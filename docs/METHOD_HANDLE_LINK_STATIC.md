# Source-bound static linkage calls

`native/providers/method_handle_link_static.asm.inc` supplies an independent
`boom_mhn_link_static_external(Context32*, rawargv, Site64*, MHFE160*)` seam.
The existing invokeExact/invokeBasic frontends are unchanged. Its source API is
`scripts/method-handle-link-static-source.py`.

Mode3's Site64 retains the MHSI magic, ABI1 and size64. D12 is 3; D16 counts
user arguments; D20 is the return Type ID; D24/D28 are source caller Type ID/CP;
Q32 points to user Type IDs, Q40/Q48 hold the canonical source epoch/namespace,
and Q56 is zero. `rawargv` contains those user slots followed by exactly one
MemberName control operand. There is no implicit MethodHandle receiver. The
canonical `boom_mhn_invoke_exact_pool` is reused; no duplicate pool is emitted.

This domain accepts 0..31 basic Object/int user slots returning Object or void.
The source frontend preserves the concrete static CP descriptor and requires
the original bootstrap MethodHandle native-varargs PolymorphicSignature
declaration. Its erased UID is provenance, not a callable ordinary native method.
The original source Class/Code, selected callsite and primitive I identity must
match. Unsupported signature families remain rejected.

The runtime uses a copy of the original pool gate with an exact source inverse;
only its private namespace and mode predicate change. It separately joins the
current MHRM, MHCT, BSPC, heap/JCLS/RTYP, opened ordinary owner, NMTH, source
epoch and full capacities. The smaller MHRM signature prefix is kept separate.
A normal typed tail MemberName must identify an ordinary REF6 method without
CallerSensitive state. Field, virtual, constructor and CallerSensitive targets
are outside this seam.

The production basic-signature canonicalizer appends the source MemberName
control Type ID to the Site's user IDs and emits a complete kind2 BSGN on the
native stack. `boom_mhn_intrinsic_signature_invoke` then strictly queries the
existing intrinsic owner. A missing published key returns unsupported; this seam
does not allocate or silently publish a cache record or RMN. A readonly BSGN
declaration is not evidence that a live cache entry exists.

The return Type ID comes from Site64. A void result retains the canonical void
ID in the complete BSGN key; it is not normalized to Object, does not add an
argument or an oop result, and leaves no value on the compiled Java operand
stack. The same backend performs the target's exact signature check and call.

The established typed static dispatcher performs ordinary RMN/NMTH/MHCT target
selection, compares the target's complete canonical basic signature, validates
references and registers its argument, control and result scratch roots across
callbacks. It calls the original raw Java entry with Context and QWORD argv;
the entry retains the original declaring-Class initialization behavior. Exact
pending callbacks and Context failures remain visible. The new outer ordinary
owner lease is released on every branch, without replacing the existing backend
or its GC/publication implementation.

The first captured use is the 934-byte `LambdaForm$DMH` template whose CP24
descriptor is `(Object,int,MemberName)Object`. It emits three raw slots while the
Site records two user slots. CP16 continues through the original selected
`DirectMethodHandle.internalMemberName` Java entry. New hidden-Class identities,
Class definition and initialization are separate components.

The separately captured 939-byte DMH template uses
`(Object,int,Object,MemberName)void` at CP24. Its Site records three user slots
and a void result while the raw static call passes all four slots. It uses the
same handler and canonical pool, with no new publisher, root bank or erased
native method implementation.

Source guards run with:

```powershell
D:/Dev/Python312/python.exe tests/method_handle_link_static_source.py
```

Native tests separately describe their source-bound controlled callback scope.
Neither these fixtures nor an accepted signature key establish complete game
startup or erase unsupported native/Java paths.
