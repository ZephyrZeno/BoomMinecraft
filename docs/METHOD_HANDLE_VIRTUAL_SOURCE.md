# Ordinary virtual method identity source

`scripts/method-handle-virtual-source.py` is a pure library. It projects immutable
MHVR128/1 metadata from explicit original Classes, ClassMethodRange8, NMTH144 rows,
MHRM class-source facts, trusted CallerSensitive facts, and fixed epoch/namespace.
It neither selects Java Code nor supplies an executable target.

`project(classes, class_records, method_ranges, normal_rows, method_facts,
method_capacity=..., source_epoch=..., namespace_token=...)` checks complete
original ownership, unique loader/Class identities, original Class/access/SHA and
NMTH declared slots. Inputs must belong to one independently verified immutable
source domain. The local checks do not replace its original source proof.
`query(model, uid, holder=..., slot=..., normal_ordinal=...)` validates a supported
UID and its logical selector inverse. `render(model)` returns MASM plus imports;
it writes no files and introduces no code, Java fields or GC roots.

The supported domain is nonstatic declarations in original ordinary classes with
MHRM source status1. Interfaces, module-info, static methods, initializers and
unavailable original class sources remain status0. Abstract/native declarations
and unresolved signature metadata may exist without executable Code. Their
presence never establishes source access, signature lookup, native provider
availability or receiver-call readiness.

Canonical flags preserve original recognized method modifiers (`0x1dff`),
`IS_METHOD`, and trusted original CallerSensitive. A private/final declaration or
final declaring Class uses kind7 and vmindex -2. Other supported declarations use
kind5 and a nonnegative logical selector. This follows the ordinary-class direct
versus virtual distinction in [OpenJDK method.cpp](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/hotspot/share/oops/method.cpp#L715)
and [methodHandles.cpp](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/hotspot/share/prims/methodHandles.cpp#L236).
Original loader/module/package/protected and caller access checks remain separate.

The logical selector is this VM's explicit ABI, not a HotSpot physical vtable
slot, a MethodUID renamed as a slot, or a legacy DSPV table ID. Indices enumerate
unique `(loader, internal Class name, method name, descriptor)` tuples in UTF-8
lexicographic order. Each Row16 inverse records the original UID, holder, slot and
NMTH ordinal. Future receiver dispatch must use this same identity and original
hierarchy selection; it cannot index a legacy table by the new number. Existing
Class/Method/Frame/DSPV identities and RMN reserved fields are unchanged.

MHVR128 header: D0 magic `0x5256484d`, D4 ABI1, D8 bytes128, D12 original UID cap;
Q16 MHRM, Q24 NMTH, Q32 dense UID Row32, Q40 selector Row16, Q48 epoch, Q56
namespace; D64 rowBytes32, D68 selector count, D72 selectorBytes16, D76 original
Class count, D80 supported count, D84 virtual count, D88 direct count, D92 domain1;
Q96/104/112/120 zero. Row32 is D0 UID, D4 holder, D8 declared slot, D12 flags,
Q16 signed vmindex, D24 status, D28 zero. Status1 must be checked before use.

The locked Java `java.lang.invoke` source package contains one direct consumer of
`getMemberVMInfo`, `MemberName.vminfoIsConsistent`: it checks dispatch index >=0
versus direct index <0 and the MemberName target. It does not use the number as a
Java array address. This bounded consumer review does not cover external native
tools, reflective access or future dynamically generated code.

The current prepared directory has 530,837 dense UID rows: 345,852 supported
declarations (222,509 virtual and 123,343 direct), including 6,345 abstract and 978
native metadata declarations. It keeps 78 unavailable signatures as metadata.
The observed abstract `BoundMethodHandle.speciesData` UID45349 has selector19461;
the separate existing DSPV table9596 retains its 18 receiver rows. These are
fixed-image evidence values, not library constants or game acceptance claims.

`tests/method_handle_virtual_source.py` covers parsed original-Class fixtures,
canonical kinds, exact flags, unsupported domains, missing/tampered source facts,
selector inverse/ordering and input preservation. Source tests and readonly COFF
validation establish this directory's contract. They do not demonstrate complete
MethodHandle invocation, runtime virtual receiver dispatch or a Minecraft launch.
