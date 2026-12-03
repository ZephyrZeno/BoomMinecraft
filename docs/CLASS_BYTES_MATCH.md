# Original Class-byte recognition before VM definition

The new assembly recognizer matches a real managed `byte[]` slice against a
Source-owned book of original Classes. It returns an immutable Row40 identity,
not a Class mirror. This implements the input-recognition prerequisite for
the still-missing `ClassLoader.defineClass1` VM operation.

Source review located the existing original Java path in the current image:
BuiltinClassLoader handles Resource manifest/package/sealing, SecureClassLoader
gets a ProtectionDomain, and ClassLoader performs preDefineClass, source
location, native1 and postDefineClass. Native1 receives seven slots: loader,
name, byte array, offset, length, PD and source String. The original native
remains diagnostic; this recognizer does not replace it yet.

## Recognition contract

`boom_class_bytes_match(Context32*,Request32*,Pool128*,operation0)` first
preserves any incoming kind or complete pending QWORD. It validates current
heap membership before reading array headers, requires the actual byte-array
tag and zero reference prefix, then bounds-checks signed offset and length.
Host buffers, arrays in another heap, other primitive/reference array kinds,
negative and oversized slices do not become Class inputs.

Source rows are sorted by defining-loader key, length, unsigned FNV64 and
Class ID. Binary search selects the first candidate. Every original byte is
then compared, continuing across equal-key candidates when necessary. The
fingerprint is only an index: equal hashes do not authorize identity. Empty,
unprovided or mismatched input retains explicit kind20. The same Class bytes
under a different defining domain do not match.

The producer joins the actual original Class catalogue and current TypeRow16
book. Only nonhidden named original types with the exact defining domain are
selected. Classfile names and complete SHA256 digests are reparsed/checked;
epoch and full type-book digest must agree across the Source handoff and its
provenance. Rows and raw bytes are emitted under ignored output, with no copied
game bytes committed to Git. This recognition is not a bytecode verifier.

The initial physical fixture contains JsonConfigurationFactory, its two
application ancestors and java.lang.Object. These four Source selections test
the reusable recognizer; they do not establish a complete class-byte book or
complete native definition support. All request/data leases remain caller
responsibilities. Matching performs no allocation, Java upcall, collection,
mirror construction, initialization, E1/E2 publication or coverage update.

## Actual checks

The final build executes two ML invocations and one LINK for an
actual/canonical complete COFF pair and one runtime-linked DLL. Physical verification closes all object
bytes, typed relocations, complete 12-byte pdata/unwind, permissions, the sole
export and the sole real runtime import `boom_heap_contains`.

The first physical checker used a wrong mature-reader method name after the
three build commands had succeeded. The old builder, plan, objects, DLL, logs
and failure are retained. A complete builder inverse fixes only RVA-to-file
API use; physical recovery ran zero additional ML/LINK commands. The actual
assembly and DLL were reused, not regenerated. Subsequent command-plan guards
were then tested against fourteen altered-plan/process/native-load cases and
the final build was produced separately. Its current recipe derives and checks
all three commands, response contents, outputs, installed tools and runtime
Source identities before execution. Historical recovery is not counted as the
final build's two ML/one LINK result.

Fifteen Source rejections include generated/hidden/array/unprovided types,
wrong names/digests/definers, duplicate IDs and two mixed-cohort substitutions.
The book's entire Row40/blob representation is independently reconstructed.
Eighty-four native cases pass using real assembly heap byte arrays populated
only through `boom_array_new`/`boom_array_store`. They cover all four original
Classes, offset slices, domain isolation, changed bytes, input ranges, current
heap/type checks, complete Context preservation and equal-key collision
comparison. Controlled collision metadata is explicitly not Source-admitted.
Tests create no Class mirror or loaded event and write no Java fields or SALC.

| Ignored receipt | SHA256 |
| --- | --- |
| `.boom/class-bytes-match-v714-a/source-b/verification.json` | `ad8409f956a4fc3585c41e654d15376a5a90d04cd4632d637428a0450e682bf0` |
| `.boom/class-bytes-match-v714-a/tests-source-b/verification.json` | `1e0258a38f8af0ec324746a4e992cfb5fee7622f33c5e28a7113290d531b7582` |
| `.boom/class-bytes-match-v714-a/build-source-tests-a.json` | `e2af2534c176b01ccc1438058380aeac6c1e04d2616da21f4a00ba2f4ef7f654` |
| `.boom/class-bytes-match-v714-a/machine-d/verification.json` | `ab3e727c3823d2afe0400dc47926269fa6af64b93a8aa08112c2b29a50c7e94d` |
| `.boom/class-bytes-match-v714-a/tests-native-b/verification.json` | `ebbbb4e9f1d05002fdaa7253db7b1dfc40d51e8481172ea1919d2b470130f0c3` |

The formal producer and builder prepare by default. Their developer-only
execution flags do not add launcher buttons or runtime compilation tools.

## Definition work still required

Native1 must next bind the actual loader, supplied name, module, package,
ProtectionDomain and hierarchy to the recognized Source row, execute required
original ClassLoader.addClass retention, and atomically commit E1. A duplicate
definition must not be swallowed by an idempotent ledger insert. E1 precedes
return to the original postDefineClass; later Java failure cannot erase an
already successful VM definition. E2 belongs to actual initiating-loader
success, not an inferred parent/caller relation.

Current forName G still bypasses the original Java define chain and must be
reconciled with those events. No complete-coverage flag has been enabled.
Current389, native41586 and Main000 remain unchanged. Recognition tests do not
establish original class loading, game startup or any GPU/multicore gain.

The next PD check has a concrete existing path: the startup factory already
calls the original SecureClassLoader.getProtectionDomain cache on the real
application loader. That cache compares the original location/certificate key;
Java preDefineClass preserves a nonnull returned PD. Native1 can read the
already bound Class PD through `boom_class_protection_domain_service` and
require exact equality with argv+40 before proceeding. Future pointer equality
has not been observed. A mismatch must not overwrite an existing bound root.
The runtime-phase restrictions on the old binder and startup publisher remain.
The pinned Source derivation is
`.boom/classloader-loaded-integration-v712-a/pd-identity-source-a/handoff.json`,
SHA256 `5440a89d39e7556820c7b89bf87abcef1be095fb9de3ec18bf8d365f9f8b2be7`.
