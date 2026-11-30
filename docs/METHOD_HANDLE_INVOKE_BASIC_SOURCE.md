# invokeBasic source metadata

`scripts/method-handle-invoke-basic-source.py` projects the original bootstrap
`MethodHandle.invokeBasic` declaration and renders readonly MHIP192/2 and MHBI128/1
data. It has no filesystem, compiler, assembler, cache allocation or execution API.

`specification(catalogue, cls, raw, ir_api=..., frame_api=...)` checks the original
Class SHA256, bootstrap/java.base identity, erased native declaration, exact
modifiers, signature-polymorphic annotation and original Frame facts. The original
method ID is provenance. The result has no ordinary MethodUID or NMTH144 row.

`project(...)` binds that specification to an explicit source epoch and namespace,
the five-kind catalogue, source type model, exact ABI and original pool renderer.
`assembly(model)` changes the old owner-pool ABI/count, appends one kind6 handler,
and emits MHBI128 and its UTF16 name. It verifies a complete inverse back to the
original five-kind source. Existing type-sort tables, owner records and managed
roots remain separate referenced providers.

Kind6 uses synthetic modifiers `0x1110`, canonical MemberName flags `0x07011110`,
REF7 and VM index -2. BSGN ABI2 contains only user parameter IDs: it excludes the
implicit MethodHandle receiver and has no trailing MemberName. The runtime
receives the MethodHandle in raw argv slot zero. Initially it supports at most
31 user arguments, with the JVM slot limit including the extra receiver.

Runtime loader/module/package/Lookup access checks remain required. Data
projection does not implement resolution, interning, VMInfo, dispatch or class
initialization and does not demonstrate game startup.

The verified source candidate replaces one original readonly pool object. Its
438 data bytes contain the unchanged five original handler records followed by
kind6, MHBI128 and the 11-unit name. Actual/canonical COFF has 22 ADDR64
relocations, no executable or mutable data and no new root span. Separate machine
proofs verify the old data and 14 relocation prefix. Publication replays complete
ASM through the unchanged renderer; it does not reselect Java or reassemble.

Run source boundary tests with:

```powershell
python -B tests/method_handle_invoke_basic_source.py -v
```
