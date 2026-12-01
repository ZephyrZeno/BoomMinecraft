# Original Log4jProvider initialization state

The admitted670 image closes the missing original class-state membership for
`org/apache/logging/log4j/core/impl/Log4jProvider`, Class51297. Its constructor
505631 and superclass Provider51987, including initializer510584, were already
selected and compiled. This change adds their required initialization wiring
without allocating another Java type, method or field ID.

The original Class has no fields and no own `<clinit>`. Its generated dependency
wrapper still has real work: call `boom_class_ensure32(boom_class51987)`, propagate
the original Context result and let the common class-state service retain its
initialization/failure semantics. A successful no-op would not close this path.

## Source and machine changes

The formal class-root selector selects51297 with the existing superclass as an
explicit provided boundary. Original locked Class/Code and generated class-state
source are checked. The Source overlay retains every old method and adds no
Java Code. The constructor is the original14-byte Code, not a replacement.

Only three actual objects change:

- `selected-dispatch`: append the real64B SALC descriptor, original48B dependency
  wrapper with FRAME72, zero-parameter64B CINV site and independent8B failure
  cell. Initialization-map row51297 and CINV record64889 change from pending
  callbacks to the real descriptor/site. The17 previous appended sites stay exact.
- `remaining-original-diagnostics`: retire the public45377 stop and two
  relocations, replacing its19 bytes with dead NOPs. Catalogue data and all
  other code, symbols and PRIVATE FRAME unwind retain their previous scope.
- `hidden-definition-entry`: register the independent failure cell before
  ensure. Selected spans26→27, selected cells32293→32294 and complete snapshot
  spans36→37. Its snapshot frame grows632→648; eight other procedures and
  their targets remain unchanged. Five local CALL displacements account for
  the changed position, retaining their original destinations.

All six actual/canonical ML invocations succeeded. Previously completed objects
were reused across reader recoveries rather than compiled again. The final
three object pairs have complete COFF checks and independent physical reviews.
Root performed one successful LINK, followed by independent actual PE checks
of all bytes, named relocations, BSS and unwind in the three updated units.

The image retains374 ordered objects and99 metadata roles, replacing three and
adding none. Namespace4eb and capacities112000/536818/195136 stay unchanged.
The old CP43 ordinary-Lambda capability, HCD6/Bank5 with184 slots/23 templates,
188+1 complete signature records, original factory and runtime DLL are inherited.
No signature canonicalization or original constructor recompilation is claimed.
The historical Source model and compiled profile retain their historical scope;
an explicit class-state capability records the new boundary.

## Real failure root and verifier recovery

`boom_batch_class_failure_root51297` is a separately proved PUBLIC QWORD root:
`.bss` offset304152,8 bytes, writable and initially zero, with no foreign label
or relocation inside its span. The actual and canonical proofs agree. It is
not presumed contiguous with any old root bank. The complete snapshot uses the
formal renderer's original bytecode with an explicit Source-only directory
projection; inherited physical flags are never invented.

The first verification attempt stalled in a Source regular expression, after
two successful ML operations. The actual69,870,080-byte Source has220045
consecutive blank lines. Whole-text `^\s*` repeatedly scanned that run. A bounded
watchdog identified the exact formal Source check; Root explicitly stopped its
own process and retained both objects and the original before snapshot.

The recovery binds the unchanged formal root-check bytecode to two bounded
Source patterns, under a strict printable ASCII/TAB/LF single-line declaration
domain. It retains the actual complete COFF and every section, label, alignment,
zero and relocation condition. Thirty-nine positive/negative cases cover the
domain, including mixed-case split statements and control whitespace. The
actual complete root check then took about2.825 seconds. This is a build-tool
measurement, not a game-performance result.

A later reader incorrectly treated `PROC PRIVATE FRAME` as a no-frame header.
The preserved actual diagnostic object was reused; the corrected header
recognition selects the original strict unwind reader. Header positives,
negatives and missing-unwind rejection cases passed before recovery. Earlier
attempts and first failures remain separate and were not relabeled as success.

## Original-entry observation

Root's strict original-entry run exited86/kind45057 at diagnostic row5149.
System phase3 was called and returned; Main initialized/called/returned remain0.
Cleanup flags7/error0/held monitors0, strict resource parsing and input checks
passed. No complete Minecraft startup, client frame or world is claimed.

An independent finite review decoded all six binary reports and joined the
original Class/Code to CP7. All29 direct inputs retained their hashes. Jimage
pins3→0 and leases2→0, and NMWO allocations/frees38/38 with live resources2→0,
agree across the retained reports. Monitor attempted0; its default zero trace
is not counted as a separate observation. The review did not rerun the guest
or repeat the three-unit machine and PE checks.

The new row is `boom_batch_call_51679_7_186`, ClassLoaderContextSelector CP7,
whose factory captures the selector and produces Supplier. The retained
Context507873/PC6 agrees with the original instruction, but is not a first-writer
observation. Neither the catalogue nor this progress separately proves the
completion state of the original51297 constructor or class initialization.
The next Source analysis and batch projection have their own evidence.

## Retained artifacts

| Ignored artifact | SHA256 |
| --- | --- |
| `.boom/original-class-root-append-v670-a/source-b/handoff.json` | `fd0ace6210b90ab689702a413bb5abc98fbd212d21031e8298c1f7b7d66dee28` |
| `.boom/original-class-root-integration-v670-a/machine-c/machine-manifest.json` | `7c1a509568d70cdf3d8f0e115dda71a0a9d971ec958cf2ae91035d0f10cc148a` |
| `.boom/original-class-root-review-v670-a/components-review-b.json` | `2258c8fbd436359126eabae2d161e6e0899dca015516dccd4caf89061aedc75c` |
| `.boom/original-class-root-integration-v670-a/image-a/build.json` | `e9acf9bdeb20152c0dbcf54f4f3301357fc22c77d60db6fed15974ea38a83f22` |
| `.boom/original-class-root-actual-graph-v670-a/admission-a/admission-a.json` | `d0ed8cc6ef747c8dfb62e4299f9d487b14f418e24639d908d7f8397c8d2c8cd3` |
| `.boom/original-class-root-integration-v670-a/run-a/execution.json` | `4f51e15fb3b6aa11fdd78e8efc10159706de7dd7f9503209caf99a64fb299277` |
| `.boom/original-class-root-natural-run-review-v670-a/review-a.json` | `229297558467309cc294860b54af9ebfbbb942037491ac626d51ebb1388455de` |
| `.boom/original-class-root-natural-run-review-v670-a/original-source-evidence-a.json` | `f3d6658414e90c19587d0823d7dc735d90bd11fde88640b24e4e1d10ae14a7fe` |

Full game, automatic client start, original Vulkan draw adaptation, world
execution and multicore performance acceptance remain incomplete.
