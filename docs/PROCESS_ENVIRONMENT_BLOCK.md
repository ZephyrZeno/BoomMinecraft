# ProcessEnvironment Windows environment block

`native/providers/process_environment_block.asm.inc` implements the Unicode
Windows snapshot part of the original Java 21 `ProcessEnvironment.environmentBlock`
native declaration. All runtime scanning, copying and cleanup execute in ASM.
It does not change the process environment or run a JVM.

The locked declaration is original method **42577**, holder **4616**, slot **17**,
access **0x10a**, `()Ljava/lang/String;`, with no Java Code. The original
`<clinit>` method 42585 calls it at PC39/CP208. Hardware Context positions left
by earlier Java methods do not establish this native's direct caller.

## Unicode snapshot and normal String

The service calls `GetEnvironmentStringsW`, scans each NUL-terminated entry and
stops at the first empty entry. An empty block can contain just one NUL; scanning
does not require reading a second code unit. Copy length includes each entry's
separator NUL and excludes the final block terminator. Leading-equals drive
entries, non-ASCII units, surrogate pairs and lone surrogate units are copied
without interpretation or normalization.

The existing `boom_java_property_copy` and `boom_java_string_literal` create a
fresh normal source-layout String, not a synthetic string representation. The
String has the original 14-byte payload, one-reference prefix and four fields:
value at 0, hash at 8, coder at 12 and hashIsZero at 13. The source producer binds
the actual heap cell, normal String layout and properties String pool. The
service verifies that the pool pointers agree before acquiring an OS block.

Every obtained W block is passed once to its matching
`FreeEnvironmentStringsW`, including copy errors and the supported-length
rejection. String copy completes before Free. The production Free call performs
no Java callback, managed allocation or collection. This uses the shared normal
factory's explicit quiescent-GC contract; it does not introduce automatic GC,
new safepoints or a new persistent root bank. A returned String needs the normal
caller/VM roots before any later explicit collection.

## Finite compatibility boundary

The shared String factory accepts at most **65535 UTF16 code units**. That exact
length succeeds. A longer snapshot is freed and returns unsupported kind20,
without truncation or a partial String.

The original JDK's W-NULL route obtains an ANSI block and invokes the original
`String(byte[])` constructor using Java's default charset. This is not equivalent
to assuming `CP_ACP`; Microsoft documents the A block as OEM characters. This first Win64 component obtains and releases a non-NULL
A block, then returns unsupported kind20. If both getters return NULL, it reports
OOM kind3. It does **not** claim full legacy default-charset decoding coverage.

The OS owns these allocation/free contracts. A failure reported by a Free with
no prior error returns kind20 and no String. The service cannot prove that a
failing OS Free released its allocation. Tests of this status use caller-owned
controlled blocks, not an unfreed Windows allocation. A prior copy error remains
unchanged even if a Free reports failure.

## ABI

`boom_process_environment_block_service(Context32 *ctx, QWORD *rawargv,
PEBP128 *pool, DWORD operation)` uses the Windows x64 ABI. `rawargv` is unused
for this zero-argument static method and may be NULL. Operation must be zero.
It returns a normal String oop or zero. Existing kind **or pending QWORD at
Context+16** returns zero before checking the operation or reading the pool,
preserving all 32 Context bytes. Copy errors also preserve their complete
Context, including a pending-only error with kind zero.

| Offset | PEBP128/1 field |
| --- | --- |
| 0, 4, 8, 12 | DWORD magic `0x50424550`, ABI1, bytes128, maximum units65535 |
| 16 | PROP112 pointer |
| 24, 32 | GetEnvironmentStringsW and FreeEnvironmentStringsW entry pointers |
| 40, 48 | GetEnvironmentStringsA and FreeEnvironmentStringsA entry pointers |
| 56 | Normal copy callback `(ctx, PROP112*, UTF16*, units)` |
| 64, 72, 80 | Actual heap-cell address, JSLP80 and normal String layout |
| 88, 92 | DWORD String type4680 and ANSI policy0 |
| 96, 104 | Source epoch and namespace token |
| 112, 120 | Reserved zero QWORDs |

Malformed metadata produces kind7 before an OS read. An unbound heap produces
kind20. A copy callback that returns NULL without kind or pending is a broken
contract and produces kind20. The callback's non-NULL result is never published
when either kind or pending is set.

The separate source producer `scripts/process-environment-block-source.py`
owns the immutable pool, PROP112 view and original native Frame/trace facade.
This provider fragment exports only the service; it contains no mutable global
state. The producer does not create Java Code for native42577 or rewrite the
original caller.

## Native validation

`tests/process_environment_block_native.py` consumes an explicit production
candidate and verification. It builds independent actual/canonical fixture
COFF and PE images around the exact production object and the unchanged normal
String factory. The fixture owns only controlled metadata and error delegates;
managed object fields are written by ASM. Tests use the real assembly heap and
Context32.

The real Windows test starts one owned process with an explicit private
environment instead of copying the invoking process's variables. No account
files, launcher state, environment values or captured blocks are recorded.
Only checks, counts and lengths are written to receipts. Four OS threads obtain
independent read-only snapshots and pair each with its real Windows Free.

The matrix covers Unicode and separator preservation, normal String/hash/GC
graph behavior, a single NUL immediately before a no-access page, exact length
boundaries, both fallback outcomes, incoming errors with an unreadable pool,
full copy errors, pending-only zero/nonzero results, controlled Free failure,
real heap OOM, malformed source pools and thread independence. Source and
production artifacts must remain unchanged.

```text
python tests/process_environment_block_native.py --candidate <kernel-candidate.json> --verification <kernel-verification.json> --output .boom/<fresh-native-directory>
```

`--validate-inputs-only` checks explicit inputs without executing native code.
`--reuse-fixture` reuses an immutable fixture receipt without rebuilding it.
This component's native result is not original Minecraft startup, original
Main execution, or complete coverage of the original native's legacy path.

The reference contracts are the locked
[OpenJDK 21u native source](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/java.base/windows/native/libjava/ProcessEnvironment_md.c),
Microsoft's read-only block and failure contract for
[GetEnvironmentStringsW](https://learn.microsoft.com/en-us/windows/win32/api/processenv/nf-processenv-getenvironmentstringsw),
and its matching-encoding release contract for
[FreeEnvironmentStringsW](https://learn.microsoft.com/en-us/windows/win32/api/processenv/nf-processenv-freeenvironmentstringsw).
