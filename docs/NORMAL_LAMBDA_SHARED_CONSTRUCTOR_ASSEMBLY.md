# Shared package constructor Class-to-ASM backend

`body(record, sources, binding=None)` in
`scripts/normal-lambda-shared-constructor-assembly.py` is a build-time backend
for the reviewed zero-capture, same-host package-visible noarg REF8 rule.
It verifies the actual allocated record/Class bytes and original
loader/module/package/constructor eligibility, then independently checks the
8-byte SAM: `new@0; dup@3; invokespecial@4; areturn@7`. It does not relax the
separate public-constructor API or claim automatic support in the generic Rust
compiler command. The backend allocates no identifiers and writes no files.

The emitted SAM ensures the actual allocated owner Class, allocates with that
owner's layout, and calls the original normal constructor entry with the new
OOP in argv0. It returns that OOP from a QWORD cell at stack offset336 inside
the inherited352-byte frame, rather than returning the void constructor's RAX.
The normal template retains the closure constructor, factory, initializer,
TYPE/LOUT/SALC data, entry wrappers, trace/depth bookkeeping and error epilogue.
The factory does not explicitly initialize, allocate or construct the target.
A complete Source inverse records the SAM replacement.

C checks both Context.kind and the complete Q16 pending value before trace
entry and after owner ensure, allocation and constructor calls. An unentered
pending-only call exits without trace leave. An entered failing call returns
zero, leaves once, returns one depth and preserves the helper's remaining
Context32, including pending and failing method/PC. It makes no later helper
call, PC update or object publication on that path. The Source CFG model uses
a pending value at4GB with zero low32 bits and includes missing/narrow guard
counterexamples. The live stack cell preserves the existing nonmoving,
explicit quiescent heap boundary; it does not admit moving, concurrent or
automatic collection through active Java frames. The independent global
failure cell is separately registered by the integration's root directory.

The current finite input is normal Class112008 with methods536842..536844,
bound factory `boom_batch_call_7335_42_186`, and original package constructor
73132 in Class7335. These are input identities, not backend constants. The
original constructor has access0, not private access2. CP38 uses its own REF5
Code TU. Runtime metadata owns Trace rows; this Code TU owns its derived data
and one failure cell. Standalone failure-storage declaration plans must not be
compiled beside it to create duplicate storage.

The C Source suite passed39 cases, including12 rejected inputs, using actual
Class parsing, whole-template inverse and finite emitted entry/core/leave CFG
models. Controlled helper states are Source analysis. Root separately compiled
the C complete actual/canonical TU with two ML invocations: complete nondebug
COFF equality, four unwind functions and one actual writable initially-zero
8-byte root with no span relocations or foreign labels passed. Independent
review `9fa6f2689e4d08d86474a2827d459dcd4b7aaff889d737e1c5dd8185da5b4d04`
closed the four pending-guard seams and the new C pair. The machine receipt is
`18ae43c1814d62c28f204f0198b4f11fd9308b07283750d9fc40df1946924c12`.

The historical B pair also used two ML invocations but missed pending-only
state; its records remain preserved and are not C admission evidence. C's
emitted complete TU reverses to B by removing exactly four Q16 guard blocks;
all other ASM bytes and the actual Class/metadata remain equal. No constructor
or SAM execution, Native fixture, final graph, Java runtime success or game
startup is established by these Source and COFF results.
