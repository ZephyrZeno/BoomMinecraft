# Source-bound static linkToSpecial calls

`scripts/method-handle-link-special-source.py` projects original static
signature-polymorphic `MethodHandle.linkToSpecial` CP instructions. It reuses
the existing CP/Class/Code/annotation verifier and production basic-signature
canonicalizer. The erased native declaration is provenance, never a new
ordinary callable native method or Java body.

The bounded source domain has an existing Object receiver, followed by basic
Object/int parameters, then one MemberName control operand. The result is
Object, exact int or void. Other narrow integral return types remain rejected;
the API does not silently admit boolean/byte/char/short as int. The static CP
has no additional implicit MethodHandle receiver.
Concrete I and void identities remain in the full source signature and key.

Each key contains the complete current-capacity BSGN header, epoch, namespace,
receiver, parameters, MemberName tail and return ID. `key_assembly` emits only
readonly bytes. `wrapper_assembly` reuses the original thin wrapper:

```asm
lea r8, boom_mhn_sigpoly_key_<type>_<CP>_184
jmp boom_mhn_intrinsic_signature_invoke
```

Context remains in RCX and the complete QWORD raw argv in RDX. There is no new
Site64, frontend pool, cache publisher, oop root bank or runtime kernel. A
missing published key remains a failure. A readonly key does not prove that
the live intrinsic cache contains it or that a particular tail target can run.

The existing bridge and typed Special backend own authorization and execution.
Ordinary methods require the original canonical REF7 RMN, NMTH row, MHVR
kind7/index-2 source record and exact MHCT ready/pending entry. Constructors
retain the existing RTCN/CINV contract and reuse the supplied receiver. The
frontend never allocates a replacement receiver or calls a default constructor.
Original reference checks, raw int slots, pending Context32, roots and cleanup
remain in the existing backend. Field, virtual-dispatch or unsupported intrinsic
records do not become ordinary callable methods through this source API.

The first captured 979-byte DMH template has
`invokeSpecial(Object,Object,Object,int,Object)void`. Its CP24 at PC16 calls
`linkToSpecial(Object,Object,int,Object,MemberName)void`: four user slots and
one control slot. CP16 still calls the original `internalMemberName` Java
method. The separate class-definition and initialization components supply
fresh class/member identities.

The separate 936-byte captured DMH template returns exact I. Its CP24 at PC11
is `(Object,Object,MemberName)int`; the receiver and Object parameter occupy
two user slots, and the final MemberName remains control. The existing typed
Special backend returns raw Java int bits directly, without boxing or treating
them as an oop. Earlier Object/void source models and wrappers are unchanged.

Run source guards with:

```powershell
D:/Dev/Python312/python.exe tests/method_handle_link_special_source.py
```

Native fixtures separately test the bridge/backend with controlled raw Java
entries and real heap/owners/collector. They do not prove the actual captured
tail RMN target or complete original Java/game execution.
