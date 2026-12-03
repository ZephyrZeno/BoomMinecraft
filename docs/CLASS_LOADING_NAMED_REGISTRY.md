# Assembly named-class loading registry

`native/runtime/class_loading.asm` implements a synchronized dictionary of
completed named scalar definitions and initiating-loader relationships. It is
a component of the unfinished `ClassLoader.findLoadedClass0` implementation.
The current original-entry game image remains the 389-object image; this
component has not been installed into that image and does not establish game
startup or a completed Java class-loading implementation.

## Runtime contract

The [versioned ABI](../native-config/class-loading-abi.json) defines Pool128,
TypeRow16, Publication64 and Control32. The three public functions are:

| Function | Purpose |
| --- | --- |
| `boom_class_loading_attach` | Bind a fresh dictionary to one JCLS heap identity, Source epoch and owner-provided lifetime cookie. |
| `boom_class_loading_publish` | Commit a completed definition, or a completed initiating relationship to an already defined class. |
| `boom_class_loading_find` | Query the exact initiating-loader/name key and return its canonical JCLS mirror. |

Entries contain `type_id+1`, with zero for an empty entry; they contain no OOPs.
Canonical Class and loader objects remain in the existing JCLS strong-root
banks. An entry's defining loader is separate from the initiating loader.
A parent definition alone does not create a child mapping. Repeated identical
publication is idempotent; a conflicting type returns status2 while preserving
the first entry and Context. Its VM caller must handle that conflict.

The implementation uses shared SRW locks for queries and an exclusive SRW lock
for publication. Only `publish` writes dictionary entries. Incoming Context
kind and the complete pending-exception QWORD both prevent further work, with
all retained Context fields preserved. Source epoch, heap, cookie, type/name
identity, defining loader and canonical mirror are checked before publication.

Each loader has an immutable coverage value. An empty lookup in coverage0 is
an explicit kind20 unsupported operation. Only Source-proven coverage1 permits
a healthy null miss. Attachment does not scan mirror caches, class initializer
states or available metadata to populate the dictionary, and it does not
change coverage. Failed class initialization does not remove a previously
published definition.

The owner supplies valid, live metadata arrays and must prove their sizes and
ownership. The registry compares borrowed heap/mirror tokens; it does not
validate arbitrary pointers as Java heap objects. It owns no heap lease and
provides no reset/unload operation. A new VM lifetime needs a new zeroed bank,
Control and cookie; the owner discards the old bank after quiescence.

## Actual component checks

Root executed two ML invocations and one DLL LINK through the formal
`scripts/class-loading-build.py` tool. Complete nondebug actual/canonical COFF
comparison passed, including code/data, section flags, symbol auxiliaries,
typed relocations and unwind. The actual DLL's one component object was
materialized and checked independently: three public functions, four SRW
imports and three FRAME procedures.

Root then executed 13 native fixture groups through
`scripts/test-class-loading.py`. These include loader isolation, definition
before initiation, coverage0/1, unbound/dirty lifetimes, full pending-QWORD
preservation, provenance rejection, duplicate/conflicting publication, eight
concurrent publishers, concurrent readers and conflicting publishers. The
fixtures use explicit opaque heap and mirror tokens. They prove the assembly
registry's contract, not a real Java definition, real heap validation, a Java
adapter or Minecraft execution.

The build tool prepares by default. `--execute-root` executes a pinned plan's
two ML jobs and one component LINK; `--verify-existing` rechecks an existing
immutable build without compiling. Its Source checks reject extra exports,
imports, unsupported includes, missing FRAME records, substituted readers,
unsafe output paths and altered tool commands. The tools are developer CLIs.
The player-facing launcher continues to have a start-only design.

## Original-call observation and JDK reference

One read-only hardware execution observation used the admitted 389-object
image and its original native method UID41586. The Source-bound entry at
RVA125545032 was checked against the actual COFF, the existing complete PE
checkpoint, diagnostic row107252 and the mapped 19-byte entry. No software
breakpoint, game code, Context or Java field was written; the observer changed
only owned debug-register state and read 991 additional live bytes.

The actual receiver was AppLoader type12030, identical to the original
ClassLoaders application singleton and JCLS loader root2, with ClassLoaders
state2. The actual String was
`org.apache.logging.log4j.core.config.json.JsonConfigurationFactory`.
That observation establishes the instance argv `[receiver,name]`; it does not
establish a successful found/miss result or grant a special case for this name.
The process retained the original diagnostic exit86 and full input boundary.

Separately, the self-authored
`java/reference/ClassLoaderFindLoadedReference.java` ran 30 checks on the
development JDK21 with CDS explicitly disabled. They exercised null/empty and
oversized names, full native dot/slash behavior, two definers for one name,
duplicate-definition failure, parent/child initiation, failed initialization
remaining findable, direct-native array lookup before/after creation, wrapper
filtering, primitive arrays and hidden-class exclusion. This is a development
reference JVM; no JVM participates in the delivered assembly runtime.

## Remaining VM integration

A correct caller still needs original String validation/normalization, exact
receiver identity, actual definition/linking and initiating publication,
complete VM resolution coverage and separate native-array behavior. There are
19 explicit integration requirements in `tests/class_loading.py`; successful
kernel or JDK-reference checks do not mark those requirements complete.

Local Source work has checked a forName publication gateway and an explicit
Class-literal resolution plan. Neither proves complete definition, package,
ProtectionDomain, loader-retention, hierarchy or ordinary VM resolution
coverage. Their Source coverage remains0, and those hooks are not installed
into the current game image.

Pinned OpenJDK Source permits qualified query-time shared-archive loading, but
it performs additional loader, module, source-location, package/manifest/sealing,
ProtectionDomain, super/interface, constraint, retention and definition steps.
The current builtin name lookup and canonical mirror construction do not yet
prove a complete equivalent. No archive-ready entry or unconditional healthy
null has been introduced to bypass the current native gap.

| Ignored receipt | SHA256 |
| --- | --- |
| `.boom/class-loading-core-component-v712-a/machine-a/build.json` | `91d17d63f429d6006586550fd89db2102a2b8b3ebc07f0090a6617e135bed566` |
| `.boom/class-loader-loaded-contract-v712-a/native-a/result.json` | `1924c0bba59b0393516732d098fabd0a27c18dfcb736849cbd99e137dd8b9108` |
| `.boom/class-loading-jdk-reference-v712-a/reference-b/verification.json` | `1192564ebc294684e24b2e64cee3606adf102e261cfb853af804fcc415ceafb3` |
| `.boom/classloader-loaded-entry-v712-a/capture-a/observation/find-loaded-request.json` | `af315c3864f5d8a60565de57e8355f89d9dc7a052ab84496e48350886bcd523c` |
| `.boom/plugin-cache-lambda-small-review-v711-a/loaded-entry-capture-review-a.json` | `7cbfe842e7b92191c50e000153ff39222d9665cccc3773dfeff629eee1de3ada` |
| `.boom/plugin-cache-lambda-small-review-v711-a/loaded-archive-primary-contract-a.json` | `adfff6a5841e335fbc837e3c19bd4dc5dcd615d6cdb55d66a08bfdfcd28f5474` |

Full original Main, client and world startup remain unverified. The delivery
renderer remains the assembly Vulkan backend; this registry component adds
no graphics object or game-performance claim.

The [scalar original-native adapter](CLASS_LOADER_FIND_LOADED.md) now has
Source validation, paired facade/service COFF and a separate service+Core DLL.
Its complete two-object PE proof does not link the original facade or grant
loaded-state coverage. The current389 data tables also remain empty, with
coverage0. The actual Java preDefine/native1/postDefine route has been located
so future VM definition work can reuse original package/PD semantics rather
than substituting an incomplete query-time archive activation.

The later [403-object archive integration](CLASS_SHARED_ARCHIVE.md) now
performs Source-qualified original Manifest/package/security acquisition and
strict definition in the real original-entry image. An internal Source-derived
probe leaves incomplete empty records non-diagnostic for this acquisition;
the existing Core `find`, metadata ABI and coverage0 are unchanged. Actual
observation records committed definitions and a genuine hierarchy E2, with
archive root frames cleared. It does not grant arbitrary negative lookup,
complete class loading, game startup or performance claims.
