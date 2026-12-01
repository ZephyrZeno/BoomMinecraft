# Original final-class public instance Lambda lowering

`scripts/normal-lambda-final-public-assembly.py` is an additive Source backend
for an original REF5 handle whose declaring class is public, concrete and
`ACC_FINAL`, and whose own declaration is an ordinary public concrete instance
method. It replays the original shared-CP Lambda contract, original Class and
Code hashes, module access and reference-loader constraints. Caller-sensitive,
signature-polymorphic, interface, nonfinal, unknown, protected, private, static,
native and abstract targets are outside this rule.

The unchanged generated Class contains its real receiver checkcast and
`invokevirtual`. Within the locked original final-class domain, no subclass can
override that invocation. The ASM calls the original `boom_mUID` public normal
entry after the cast and a null check at the actual invocation PC. It neither
claims an existing selected virtual thunk nor calls the business `_body`
directly. It does not initialize the target as if the invocation were static.
Null becomes the existing kind4 exception path. The new SAM rejects Context
pending before depth/Trace/PC mutation and checks kind/pending after its typed
receiver, casts and original entry call.

The original normal-Lambda constructor, factory and definition data remain the
published template. This change does not extend the new SAM pending guarantee
to those unchanged constructor/factory templates. Changes to Class/Code bytes,
loader/module/type identity, transformations or class finality invalidate this
Source binding and require regeneration. The separately verified current COFF
owner record is a caller input; `binding()` does not authenticate machine or
PE admission from its `verified` field. Builders must still bind actual symbol
ownership, paired COFF, named relocations, unwind and the independent root cell.

`binding(record, sources, owner)` and `body(record, sources, binding)` follow the
existing normal-Lambda Source interfaces. The normal public/private assembly
dispatchers are unchanged. An upstream Source phase must explicitly choose this
rule after its final-class proof; this publication adds no blanket fallback for
an unavailable virtual dispatch site, automatic compiler orchestration or mod
transformation support.

The production witness is the frozen FindOps CP38 record: original Optional
Class6541 has raw access49 and Class SHA256
`49abaaba3ffcf319016dfa433041196abcdcdc89da01f5c99f90a3ad802c3d45`.
Its public `isPresent()Z` UID65298 normal entry is in the retained selected Code.
The generated SAM536841 casts at PC2 and invokes at PC5. The complete standalone
Source is8561 bytes, SHA256
`b181a76f3513c9ea0bbc53713ab586b39806cf543734d02b99739ede272cf182`.
The actual pair had four unwind functions and one true8B failure cell, reviewed
in `.boom/final-public-Code-review-v700-a/review-c.json` with SHA256
`270905caf3dbe48f33973fc199eb0d197521fb3a651f26783513a5d2d8d4ec38`.
These are Source/component facts. They do not establish execution of the new
factory, constructor, SAM or original Main, or full original game startup.

Run the bounded pure Source tests with:

```powershell
python -B scripts/test-normal-lambda-final-public-assembly.py
```

For a real Source replay, supply exact path/SHA256 pairs for `--record`,
`--source-prefix`, `--owner-proof` and `--expected-assembly`, plus a fresh ignored
`--output`. The Source prefix is the original normal-Lambda expansion manifest;
the owner proof has the independently verified `targets` records. The test uses
the original Class readers and renderer, emits `normal.asm`, checks every byte
against the actual compiled Source and writes its proof. This performs no ID
allocation, assembler, linker, native host or Guest execution. Generated Classes,
original inputs, complete ASM outputs and local integration/observer drivers
remain ignored and are not part of this three-file publication.
