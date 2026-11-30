# Static Special signature bridge native regression

`tests/method_handle_link_special_native.py` uses explicit prebuilt typed Special
and signature-bridge candidates, proofs and a complete actual/canonical fixture
DLL. It does not assemble production code. Its independent Python protocol
fixture is `tests/fixtures/mhn_link_special.py`, which inherits the existing
formal normal-heap Special fixture and reuses its controlled ASM raw target.
There is no additional helper ASM to publish or runtime implementation in Python.
The already maintained `tests/fixtures/mhn_special_dispatch.asm` remains the
exact compiled metadata-helper source; its digest is checked by the CLI.

The suite has eight groups and nine requests. The captured packet shape is
`(Object,Object,int,Object,MemberName)void`, represented with explicit fixture
Type IDs. It tests an ordinary canonical REF7 method through the real MHVR
query/interner, NMTH/MHCT and published-key bridge; preserves receiver and I
slot order; discards a non-oop return sentinel for void; and retains the existing
constructor REF7/receiver/Class-initialization domain separately. Missing keys
do not publish or execute a target. The suite also checks pending Context32,
signature-unavailable rejection and a null existing receiver.

Actual GC inside the raw callback must keep the receiver, both reference
arguments and MemberName alive. A subsequent collection after finally-release
must reclaim all four. The root-count lower bound is four managed input roots;
void has no result root. A prior test-driver assertion inherited a larger count
from a reference-result test; that failed attempt remains separate evidence.

Python writes only controlled VM metadata. Normal objects and managed fields
use existing ASM helpers. The raw targets and class initializer are fixtures;
the actual captured tail RMN target, original Java execution and complete game
startup are not established by these tests.

Pass `--production-candidate`, `--production-verification`, `--bridge-candidate`,
`--bridge-verification`, `--fixture-verification`, and `--output`. Optional
`--fixture-dll` and `--runtime-dll` must exactly match the proof digests.
`--native-verification` binds the sealed eight-group/nine-request receipt.
`--validate-inputs-only` validates these direct artifacts and maintained helper
source without any DLL load, native rerun, assembler, or recursive historical
Source/PE verification. Real execution requires an externally owned 45-second
process timeout. `--help` lists all inputs.
