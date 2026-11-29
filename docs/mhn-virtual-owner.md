The new `boom_mhn_virtual_owner_intern(oldOwner RCX, Commit64 RDX,
sourceVirtualPool R8)` is an independent admission helper. It changes neither
the existing REF6 interner nor the old Record128/find/close/root-bank layout.
It returns status DWORD: 0 success,2 closing,3 full,4 invalid/unsupported,
5 stale epoch. The supplied normal VM spans are immutable
through the call. This is not an untrusted host-pointer sandbox.

Commit64 is byte-for-byte the ordinary owner format:

| Offset | Field |
| --- | --- |
| D0/D4/D8/D12 | original MethodUID / declared holder / declared slot / canonical flags |
| Q16 | actual NMTH144 row, within the exact existing normal-method pool |
| Q24 | zero; no arbitrary entry supplied |
| Q32/Q40 | real canonical holder Class mirror / fresh normal zero-field RMN |
| Q48 | old owner's canonical source epoch |
| Q56 | result RMN, initially zero |

The caller must hold `boom_mhn_method_owner_enter` until completion. All Class
loads/RMN class initialization precede fresh normal RMN allocation; there is
no intervening Java callback between allocation and this native interning.
The helper performs heap/layout, canonical Class loader/module/source identity
checks without a Java callback or allocation, then locks only for publication.
No Context is passed or changed; validation has a private native Context32.

Source identity/canonical kind comes from Core's separately verified immutable
virtual directory. The helper checks original UID=ClassMethodRange.first+slot,
exact NMTH144 membership/owner/slot, recognized modifiers, true CS fact,
canonical flags and epoch. It rejects static rows and identities not admitted
by that directory. Abstract Code0 declarations are legitimate metadata and do
not require a selected executable entry/body. An input REF5 is not assumed
always canonical REF5: private/final direct normalization to REF7 must be
explicitly proven by the original source directory.

Publication remains original Record128: state2/kind1; UID/holder/slot/flags at
D16/20/24/28; epoch Q32, actual NMTH144 row Q40, root-pair indices D64/68;
all original reserved fields remain zero. Roots[2*i]=RMN,Roots[2*i+1]=holder.
Canonical identity is the original method UID/source epoch, with exact metadata
and holder matching. Extra racing RMNs become ordinary heap garbage.

No new oop bank/span or Java field is introduced. Generic old find/close are
retained. VMindex stays in the source-proven virtual identity directory; it is
not stored in Record128 reserved fields. This helper does not supply virtual
target dispatch, VMInfo(-2), MethodHandle invocation or new access permissions.

The third argument is Core's exact `boom_mhn_virtual_pool`, MHVR128/1.
The additional pure query `boom_mhn_virtual_source_query(pool RCX,UID EDX,
actual NMTH144 row R8)` returns the source Row32 or NULL. No Context, oop,
allocation or lock is involved. It revalidates epoch/namespace, the original
row/declared UID/class status/recognized mods/CS and the source canonical kind.
For virtual kind5 it inversely verifies the logical selector Row16 and NMTH
ordinal; for direct kind7 it requires vmindex=-2. The logical selector index
is a fixed-image VM identity, not an original HotSpot physical vtable slot.
Root's metadata resolver/VMInfo can reuse this query without a second parser.


The reusable source API is `scripts/method-handle-virtual-owner-source.py::assembly(kernel)`;
it renders one standalone unit from `native/kernels/mhn_virtual_owner.asm.inc`.
The source directory is a separate explicit input produced from the same original
NMTH/Class inventory, canonical owner epoch and loader/module namespace. The
helper validates individual declared identities; it does not prove an arbitrary
caller-supplied directory is a complete or authentic original Java universe.

`tests/method_handle_virtual_owner_native.py` exposes `Fixture(runtime,dll)` and
`run_cases(runtime,make_fixture)`. Its CLI takes explicit runtime and fixture DLLs
and writes to a fresh ignored project output. Only fixture metadata are synthetic;
normal Class/RMN allocation, owner admission/publication/close and quiescent heap
collection execute actual ASM. The eleven completed cases include concurrent
canonical identity, real shared-bank exhaustion, busy close, rooted survival and
collection after withdrawal. They do not execute a virtual target body, an
automatic/concurrent collector, a complete MethodHandle or Minecraft startup.

The production candidate separately binds the real MHVR source/machine proof.
Abstract Code0 declarations need no executable entry for metadata identity;
their later receiver dispatch and MethodHandle invocation need independent proof.
