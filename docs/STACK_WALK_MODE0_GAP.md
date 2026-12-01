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

## Required implementation

The existing [Class-only v2 contract](STACK_WALK_CLASS_ONLY_V2.md) remains intact.
The received number alone does not prove which original Java constructor path
produced the receiver or whether the current field read is correct. The dynamic
receiver identity and Source constructor/field chain must be checked before
choosing a compatibility extension instead of a translation fix.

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
