# Actual original-entry StackWalker mode 0 stop

The admitted 381-object image reaches the assembly StackWalker service with a
real mode 0 request. The retained Class-only v2 service implements mode 6 and
rejects this request at its first mode guard. This is the current observed
original-entry blocker; the original client and world have not started.

The latest image and strict natural run remain the ones recorded in
[the seven-Lambda integration](NORMAL_LAMBDA_BATCH_RUNTIME.md). No game object
was changed for the investigation. In particular, no mode check was bypassed
and no empty or fabricated stack was returned.

## First write, rather than final Context

The strict natural run exits 70 with kind 20 and retained method 43030/PC36.
That retained method is the original `AbstractStackWalker.beginStackWalk`.
Its PC36 invokes `FrameBuffer.frames`; the original native call is at PC39.
The final retained method/PC alone did not identify the error writer.

A bounded debugger observation of a new project-owned process watched the
four-byte Context.kind cell with one hardware write breakpoint. It captured the
first kind 20 at depth 14. Current-image export, COFF and runtime-function
evidence independently joins the observed instruction to:

| Item | Actual current image value |
| --- | --- |
| Retained object role | `stack-walk-class-only-v2-service` |
| Procedure | `boom_provider_stack_walk_service` |
| Source branch | `sw_service_unsupported` |
| Writing instruction RVA | 149896977 |
| Six instruction bytes | `c7 03 14 00 00 00` (`mov DWORD PTR [rbx],20`) |
| Hardware trap RIP after the write | 149896983 |
| Containing runtime function | [149895730,149897044) |

The bounded join materializes the complete retained service COFF's code, data,
named relocations and six unwind records in this image. It does not repeat the
entire older graph audit or select an owner from the retained Java method.

## Actual request and rejected predicate

A second fresh owned-process observation adds only two reads in the creating
thread's original private committed stack allocation: the argument span (96
bytes, of which 64 are the eight native arguments) and the active Record128.
Both spans are checked for readable committed memory and a common original
stack allocation. The additional-read limit is 224 bytes. The adjacent 32
argument-span bytes are opaque; no Java object, heap pointer or SWCP pointer is
followed.

The actual native argument values are:

| Argument | Captured value |
| --- | --- |
| receiver | nonzero original object reference |
| mode | **0** |
| skip | 0 |
| continuation scope / continuation | 0 / 0 |
| requested count / start | 6 / 2 |
| frame array | nonzero original object reference |

The active record has only its Context and pool references initialized. Its
receiver, mode, generation and cursor remain zero. Together with the exact
Source control flow and first-writing branch, this identifies the first
`mode != 6` guard. It does not establish the receiver's dynamic Class, the array
type or the contents of any Java field. Those pointers were deliberately not
dereferenced by this observation.

Both child processes terminate naturally with exit 70, no observer error or
timeout. The observer changes only debug-register state, restores its slot
after capturing the target and uses no software breakpoint or writes to code,
Context, Java fields or metadata. The restoration path and reported restored
state are checked; an independent post-restoration register sample is not
claimed. This is diagnostic observation, separate from the strict resource
parsing of the prior natural run.

## Follow-up typed receiver observation

A further fresh owned-process observation checked the actual heap cell through
its current SWCP relocation, the HeapHeader128 and two ObjectHeader32 records.
It followed only the receiver payload, bounded to 72 bytes, and used 496
additional bytes in total including the prior stack reads. Heap arena/block
bounds, live flags and actual current RTYP tag relocations were verified before
interpreting a field. Unknown tags or any failed check stop further reads.

The receiver is current Class4669,
`java/lang/StackStreamFactory$StackFrameTraverser`, with 72 payload bytes and six
reference-prefix slots. Its real mode field at offset48 is 0 and agrees with
the native argument. The array is Class58326, `[Ljava/lang/StackFrameInfo;`,
with eight reference slots and 64 payload bytes. Array elements and receiver
payload references were not followed.

This distinguishes the observed request from a `CallerClassFinder`/mode6
request. Original constructor Code is consistent with the ordinary traverser's
initial mode0; the observation does not claim that every constructor instruction
was traced. The child again exits70 at the same first mode guard, with no
observer error or timeout. It supplies no implemented general walker or startup
success.

## Required implementation

The existing [Class-only v2 contract](STACK_WALK_CLASS_ONLY_V2.md) remains intact.
The received number alone does not prove which original Java constructor path
produced the receiver or whether the current field read is correct. The dynamic
receiver identity and Source constructor/field chain must be checked before
choosing a compatibility extension instead of a translation fix.
The bounded follow-up above completed that check for this request.

Supporting a general mode 0 walk requires the original frame objects, their
method/Class metadata, buffer and continuation protocol, original Java callback,
and Source-derived filtering and error behavior. Widening the numeric guard
alone would not implement that contract. A new mode-specific implementation
must preserve the existing mode 6 behavior and reject unsupported operations
with their actual error.

A separate current-capacity Source check found no frozen type-capacity field in
the readonly SWCP144. Its 15 named references still point to current globals:
JCLS capacity 112007, RTYP 106121 rows/capacity112007, and TracePool 507046 rows.
Historical numbers in the older Source model are not runtime guards. This does
not prove the service supports arbitrary current frames; it rules out changing
a nonexistent SWCP capacity as the fix for this observed mode rejection.

Vulkan remains a separate unfinished client integration. None of these
StackWalker observations links a graphics component or establishes an original
draw, game window, world, full startup, or multicore performance result.

## Preserved local evidence

Generated inputs and observations stay in ignored project directories.

| Artifact | SHA256 |
| --- | --- |
| `.boom/normal-lambda-batch-first-kind20-source-v683-a/source-a/handoff.json` | `cc3e95dc5eeb25182c44911c04c659771a5c0a6cc6ca87a9ee56dea417bfcf30` |
| `.boom/normal-lambda-batch-first-kind20-source-v683-a/prepare-c/observation/execution.json` | `e2cfd2f855ab0ff564eeaef74c2718a43e66a89beb3080161dc1c65099e8aa72` |
| `.boom/normal-lambda-batch-first-kind20-source-v683-a/prepare-c/observation/first-target-kind.json` | `689715efb82aab4dac92a357a9e445303bf086623a1d5f844d42a01e6ec2868d` |
| `.boom/normal-lambda-batch-first-kind20-source-v683-a/capture-c-review/review.json` | `0a0086d3fbc912f1256a1e7c9a8aa9c1984e58ac23f5a359cd437f3465c77e05` |
| `.boom/normal-lambda-batch-first-kind20-source-v683-a/handoff-c.json` | `ebdbb959d6b4a6af391d9bb3ab03c85fd713f36dc0e2326e0e46fa50e434981e` |
| `.boom/stack-walk-current-capacity-source-v682-a/facts.json` | `b024d65726e8e324b4561cd4738443035952884a27ed9c698cb6a1bc3fe1e188` |
| `.boom/stack-walk-mode0-source-v686-a/prepare-d-b/observation/execution.json` | `c6acaef0951088d3f79d6d86cd6d52e990da5e90d0503124fbd8c43077d414fa` |
| `.boom/stack-walk-mode0-source-v686-a/prepare-d-b/observation/first-target-kind.json` | `c143470bad478ddfc7da8a73d2900332479e57bae9359fd92b18c5421197824a` |
| `.boom/stack-walk-mode0-source-v686-a/capture-d-review/review.json` | `89608e588694cd91b2cc944f91d999d4c10f8efaac44b014b4b80297624d8c6b` |
| `.boom/stack-walk-mode0-source-v686-a/handoff-d-actual.json` | `98e33e19877debc620483416a956249c94d82092aea1ff6025e027605ac09a32` |

## 695 subsequent actual image

The [formal mode0 runtime and metadata producer](stack-walk-general-mode0.md)
record the later actual384/root45 image separately. Both intern calls now pass
Context, an owned one-QWORD argv, and Pool96 in the actual runtime ABI. The
service pair and actual PE bindings were independently checked.

The later strict original-entry run exits86 with kind45057/0xB001 and diagnostic
row6108. This row is the shared CP38 Predicate factory in original
`FindOps$FindSink$OfRef.<clinit>` at PC11/38. The retained Context UID73102/PC4
belongs to outer `FindOps.makeRef`'s getstatic; it is not the direct indy caller.
Main initialized/called/returned remain0; strict resource checks pass with
cleanup7/error0/held0. No dedicated mode0 callback/counter, identity-root, or
Trace sample was exported, so callback entry/return and complete original
startup remain unproven. This later result does not relabel the earlier kind20
and kind7 observations or claim a first-writer sample for kind45057.

Independent natural-run scope:
`.boom/stack-walk-general-intern-natural-run-review-v695-a/review-a.json`, SHA256
`e6b1bc62e926eb53f07b6081a790902e61f6156da202093439002fedd7d6e9a7`.
