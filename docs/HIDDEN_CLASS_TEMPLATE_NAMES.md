# Exact template names in hidden-Class ABI3

`native/providers/hidden_class_define_v3.asm.inc` accepts HDCP256 versions1,2
and3. The version1 and version2 native files and the original
`hidden-class-source.py` renderer remain byte unchanged. ABI3 is a new image
contract; live bank-version migration is not implemented.

The earlier templates share the nominal name `java/lang/invoke/LambdaForm$MH`.
The next captured Classfile is a934-byte `LambdaForm$DMH`. Its bootstrap lookup,
ClassData, flags10 and initialize1 domain remain the same. The names differ in
length and must not be admitted by merely increasing the old common-name limit.

## Source and native layout

TemplateRow32 retains its exact bytes pointer, byte length, ordinal and owned
slot count. For ABI3, Q24 points to a native immutable NameSpan16:

| Offset | Value |
| --- | --- |
| Q0 | Pointer to original internal-name UTF16 words |
| D8 | Nonzero UTF16 unit count, at most65535 |
| D12 | Reserved zero |

The pool validates every span. Template0's words pointer and count must equal
the legacy common-name fields at Pool.Q176/D184. Other templates can share the
same immutable word span when their original names are equal. No Java oop is
stored in a name span, slot or native definition record. Slot64 membership,
Record128 identity/nonce, classData-before-clinit, roots and lifecycle are the
existing contracts. Bank.D4 records the actual pool version.

Only ABI3 defers nominal-name checking. It first validates and matches the full
bounded Classfile bytes, then compares a supplied normal String against that
matched template's exact original name, before acquiring any definition slot.
The original dot-to-slash normalization is retained. A null supplied name keeps
the original infer-from-Classfile contract. Unknown bytes or a wrong name do
not consume a nonce or slot. ABI1/2 retain their earlier common-name check and
zero-reserved TemplateRow.Q24 rule.

The pure `scripts/hidden-class-names-source.py` API is:

```python
names = template_names(classfiles)
model['template_internal_names'] = names
text = data_assembly_v3(model, slots, classfiles, symbols=None)
```

Every name is parsed from the actual complete Java21 Classfile. The explicit
names and existing SHA256 list must match those bytes. Template0 must retain
`model['nominal_internal_name']`. Source compilation, effective lookup domain,
per-definition names/IDs, registered Class/static/failure roots and original
Java Code remain separate required evidence. This renderer creates no code,
identity, oop, permission or runtime registration.

The metadata projector also admits the observed static DMH entry
`invokeStatic(Object,Object,I)Object`, plus its original `<clinit>()V` and one
static final LambdaForm reference. Its I parameter remains I. Namespace
declarations, original descriptors, Code hashes/lengths and annotation-derived
Frame flags are checked exactly. The nineteen metadata emission algorithms
are unchanged; typed Java emission and linkToStatic execution belong to their
separate source/native providers.

## Verification scope

The unchanged version3 production object passed12 native groups/27 requests.
The small fixtures cover ABI1 and ABI2 positive compatibility, MH/DMH exact
names, two same-length934-byte templates with different nominal names, wrong
name/unknown-content zero reservation, null/dotted names, invalid NameSpan
metadata, preservation of ABI2 reserved-field rejection, two real callback GC
collections and close-busy, and four OS threads defining eight fresh Classes
across two names. The same-length renamed Classfile is a controlled source
fixture. Initializers are controlled ASM callbacks, not execution of its Java
body. Original captured Java compilation and whole-graph execution require
their own receipts. The fixed-image no-Class-unloading profile remains explicit.

`tests/hidden_class_names_source.py` checks the pure name/artifact boundaries
and byte preservation of the old ABI files. Its declaration-only Classfiles
are renderer inputs and are never reported as executable Classes.
