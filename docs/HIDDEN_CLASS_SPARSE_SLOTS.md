# Explicit sparse hidden-definition slots

`scripts/hidden-class-sparse-slot-source.py` renders a versioned HDCP256/6 front
and bank data. It separates the complete runtime Class capacity from the number
of precompiled hidden-definition slots. An ordinary compiler Lambda appended
after hidden slots increases JCLS/RTYP capacity without becoming a new HCD slot
or template. The legacy `base + slotCount == globalTypeCapacity` check cannot
represent that state.

This is an additive Source API. ABI1..5 private functions retain their complete
Source; only their three public leaf wrappers are renamed private delegates.
The unchanged public open/close/define0 signatures select the new front only for
the exact canonical pool with version6. All other versions retain the original
delegate path. No original Java Code, generated constructor/SAM, Class identity,
namespace reservation or root registration is supplied by this library.

## Pool6, Bank5 and the ordered map

Pool remains256 bytes. Bank128 stays ABI5; Record128, Slot64 and Policy64 retain
their existing formats. Pool6 consumes the last24 formerly reserved bytes:

|Offset|Type|Source-owned value|
|---:|---|---|
|232|QWORD|Pointer to readonly `boom_hidden_class_slot_type_ids`|
|240|DWORD|Complete global type capacity, equal to JCLS.D12|
|244|DWORD|Map count, equal to Pool.D12 slot count|
|248|QWORD|Reserved zero|

Native validation requires the exact canonical map symbol, DWORD alignment,
nonNULL pointer and map count. Capacity must be in1..0x100000. The first map entry
must equal the retained original HCD baseline; entries are strictly increasing,
unique, at least the baseline and below the complete global capacity. Slot
validation uses the ordinal to read the actual TypeID and then retains every
existing TYPE, SALC, Class-root, field, method and policy check. It no longer
derives a TypeID from `baseline + ordinal`.

The Source validator additionally requires the map to equal the explicit slot
TypeIDs and Class-root indexes and excludes ordinary normal additions. The
Source caller must provide the complete current namespace. This validator does
not reserve IDs or prove that a caller-supplied namespace is globally free.

For the verified post-hidden ordinary append, the map remains184 IDs111815..111998,
the template directory remains23 entries, and global capacity becomes112000.
Ordinary Class111999 is excluded. The same format permits future HCD append
after ordinary-class holes, when an explicit source-owned namespace authorizes
those later slot identities.

## API

|Function|Result and boundary|
|---|---|
|`validate_slot_map(model, slots, global_capacity, slot_type_ids, excluded_normal_ids=...)`|Checks the explicit ordered map and slot/root identity. It performs no allocation or live memory access.|
|`assembly_v6(original5)`|Returns a complete MASM TU and literal Source inverse/finite-seam proof. Input is the complete maintained ABI1..5 TU, normally constructed by `hidden-class-captured-policy-source.py::assembly` from committed v3/v4/v5 fragments.|
|`data_assembly_v6(model, slots, classfiles, global_capacity, slot_type_ids, ...)`|Returns complete bank Source and inverse proof. Preserves all old templates, policies, names, slots, mutable Bank/Record storage and root references. The only data changes are version6, the new tail fields and a readonly map.|

The implementation clones the existing ABI5 front through exact source seams.
The new front has nine private functions: six FRAME functions and three leaves.
The original ABI1..5 private procedures remain exact. No mutable native global,
new Java method or system import is added; the sole extra kernel data import is
the canonical readonly map. Bank publication and repeated open deliberately use
ABI5 despite the Pool6 front.

The renderer retains existing per-template source/domain/bytes checks. Its
bounded legacy-renderer clone replaces only the implicit dense slot identity
comparison. The original dense renderer itself is unchanged and still rejects
a sparse input. Policies1/2/3 retain their prior lookup, name, loader/module,
ClassData, flags, initialization and storage contracts. Error/finally, callback,
owner and temporary-root behavior is inherited, rather than redefined here.

## Pure Source tests

`tests/hidden_class_sparse_slot_source.py` is self-contained with committed
project sources. It constructs the original TU from the committed v3/v4/v5
fragments and reuses `HiddenBankPolicySource.model()` for a synthetic two-template
bank, adding explicit `[None, None]` definition-source entries for policies1/2.
It requires no saved development artifacts, assembler, DLL or external archive.

The11 tests cover dense slots with a larger global capacity, sparse holes and
actual Class-root offsets, whole data inverse and unchanged mutable storage,
retained old-renderer rejection, changed policy/Class bytes, wrong map order,
count/baseline/bounds, slot/root mismatch, ordinary overlap, unchanged old private
procedures/public API and invalid whole-TU input. They are Source checks, not
native or namespace admission.

```text
D:/Dev/Python312/python.exe -B -I tests/hidden_class_sparse_slot_source.py
```

## Completed finite validation

Root built the actual/canonical production kernel and bank with four ML calls.
The complete objects matched canonically. The full kernel Source was124613 bytes
with SHA256 `cf909c1af8fd4c6f266c9efb5e6dddcffda83cc8b456dea69a829a28cdbc087b`;
bank Source was163729 bytes with SHA256
`5fa52a57be70f7f1ad43502837652302b1b5acf0bac2a9072fdaeec667f755fd`.
Publication independently replays the installed formal API and requires those
whole outputs, including all184 slots and23 policy/template inputs, to match.

Root's real native component matrix passed21 cases, with25 top-level define0
calls and one separately counted explicit open. It used controlled metadata and
initializers over the actual ASM heap. It covered dense/sparse canonical mirror
identity, the three policy profiles, strict metadata rejections, pending32 full
Context preservation, quiescent GC roots and the original ABI1..5 delegates.
Every owner/heap closed. Sparse holes in that fixture are controlled test
metadata, not additional captured Java Classes. Inherited internal open/close
calls are not presented as part of a complete production-call total.

The original actual map test object was assembled successfully before a
native-only COFF reader rejected the data-only fixture for missing unwind
tables. That failed attempt remains preserved. Recovery reused that exact
actual map object, assembled only the canonical map, then linked the two small
DLLs. A strict data-only reader checks96 zero bytes, one map export, no code,
imports or relocations; the production kernel retains its native unwind reader.
Full fixture COFF and PE equality passed. No synthetic pdata was added.

The bounded validation references are:

- Source review: `.boom/hidden-class-sparse-slot-machine-prep-v665-a/source-review-a/review.json`, SHA256 `ee2116351a634440f082298bc56889ea1aacc8840bf7a5c1e263510cc7644b2a`.
- Production pair: `.boom/post-hidden-normal-integration-v663-a/hidden-sparse-machine-b/verification.json`, SHA256 `a9a8571cde14bd77063964922c828f7ed3a032e3394db3fb6dcd01b7390e4689`.
- Small fixture COFF/PE: `.boom/hidden-class-sparse-slot-source-v665-a/fixture-b/verification.json`, SHA256 `5d59c8806f107451db857f25616db5f605c9dd18e8a59c76d87acc1efa2958f5`.
- Native matrix: `.boom/hidden-class-sparse-slot-source-v665-a/native-a/verification.json`, SHA256 `024f876750a1d4bb6f692aec756cea48ac3b6e6af4f06cb99973882371a133ae`.
- Independent HCD machine/native join: `.boom/post-hidden-normal-components-review-v663-a/HCD-join-checkpoint.json`, SHA256 `9ab7ea8868ccb10ba1b5190651b12ff79ebbfba5088fc88be6926d7e7a82f1c5`.

At this publication milestone actual374 was linked; this handoff does not
include an actual374 run, original CP43 factory, constructor or SAM completion
proof. Any later original-path result requires its own observation receipt.
The Source and controlled native results do not establish full original
Minecraft startup or full game readiness.

The subsequent [actual374 original-entry observation](POST_HIDDEN_NORMAL_RUNTIME.md)
has its own strict report and independent review. It reaches a different
class-state membership stop, with Main still uninitialized. That later result
does not expand this component's21-case controlled native scope or prove
original constructor/SAM completion.
