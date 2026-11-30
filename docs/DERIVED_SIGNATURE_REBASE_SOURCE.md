# Rebase readonly signature keys after type-capacity growth

`scripts/derived-signature-rebase-source.py` is a pure build-time source
operation. It updates complete BSGN1 records embedded in an existing verified
assembly unit when the fixed BSPC type capacity grows. The game runtime and
its canonical-signature guards remain assembly and are not changed.

`project(source, keys, old_model, old_sorts, new_model, new_sorts,
canonicalize=...)` returns new assembly bytes and inverse evidence. `keys`
maps explicit source symbols to their proved original complete BSGN bytes.
The two BSPC models must share the source epoch, namespace token, canonical
type IDs and slot contract. Both sort vectors must match their source digests;
the entire old sort prefix must remain byte-identical.

The callback has signature
`canonicalize(model, sorts, kind, arguments, result) -> bytes`. The caller
must bind it to an independently verified production canonicalizer and seal
that tool identity. Each old full record must equal production output. Each
new full record must equal the old record with only uint32 capacity D48
changed. The source operation also checks canonical parameter/result types,
receiver and terminal MemberName/NativeEntryPoint rules, and slot counts.
It supports BSGN ABI1 kinds1..5; invokeBasic ABI2 records require a separate
explicit extension and are rejected here.

Every byte declaration beginning with BSGN magic must be covered by the
explicit key mapping. The source edit changes only the decimal tokens encoding
D48, preserving line grouping, labels, all other key bytes and the complete
surrounding assembly. An inverse reconstructs the exact input bytes. No Class,
Type, method, field, static storage, root bank, callback, Code, Frame or runtime
guard is synthesized or relaxed. Capacity rebasing neither publishes a live
intrinsic record nor proves its target is callable.

The first actual use rebases the eight template7 inline Special keys from
111879 to111887, against the actual327 TYPE/static unit. All eight old/new
records were checked by16 calls to the verified production563 canonicalizer;
the existing source-bound Special validator separately accepted all eight new
consumer models. Original compiler/source receipts are retained under their
original identities; the new keys are an explicit consumer delta. Assembly,
COFF complement checking and actual-image execution remain separate steps.

`tests/derived_signature_rebase_source.py` exercises source preservation,
repeated-label shape coverage, stale reapplication, type-prefix/identity
rejection, unsupported record versions and callbacks that change more than
capacity. These tests use a controlled record encoder and do not replace the
production native-canonicalization evidence.
