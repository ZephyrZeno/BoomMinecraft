# Original Java source deltas

`scripts/original-source-delta.py` compares two explicit original-source
selections and replays only their newly selected compiler procedures. It uses
the original Class files and the cached output of this project's Java-to-ASM
backend. It neither copies Java method bodies from another runtime nor creates
replacement implementations.

The API provides two operations:

- `source_difference(previous, current)` rejects changed old Code, function,
  Class, native, literal, dispatch and handler facts. It returns the exact new
  facts, ordinary root counts, diagnostic differences and invocation-site
  updates. Original Class/Method/Field namespaces and runtime/provider inputs
  must retain their identities. Every declared identity key must exist in both
  selection dictionaries; incomplete legacy selections are rejected rather
  than treated as an unchanged namespace.
- `project_code(summary, classes, current, delta)` validates the new original
  Class and Code hashes, locates the self-backend's cached procedures, and
  returns source bytes, exports/imports and complete procedure provenance.
  Every projected body must match the selected source hash. The output includes
  ordinary method functions, Class initializers and selected dispatch/concat/
  array-clone thunks. An unknown function category is rejected.

Both operations accept ordinary in-memory dictionaries. The CLI reads explicit
previous/current selection manifests, the original batch summary and original
Class JSONL file. Every file has an explicit SHA256 argument. Its fresh output
must remain below the installed project's ignored `.boom`, `target` or `dist`
directory. The installed root is found from the Cargo package marker. The
module imports no `.boom` helper and encodes no source epoch, Class ID or batch.

```text
python scripts/original-source-delta.py \
  --previous OLD_SELECTION --previous-sha256 OLD_SHA256 \
  --current NEW_SELECTION --current-sha256 NEW_SHA256 \
  --summary ORIGINAL_SUMMARY --summary-sha256 SUMMARY_SHA256 \
  --classes ORIGINAL_CLASSES_JSONL --classes-sha256 CLASSES_SHA256 \
  --output FRESH_IGNORED_DIRECTORY
```

Source selection remains the job of the existing normal selector. Its explicit
source Class and method roots, source-only profile, provider packs and original
inputs must be recorded separately. This API does not grant selection policy
or turn an unselected declaration into provided Code.

A previous full Source receipt continues to cover exactly its own previous
manifest. A delta replay is a separate, narrower proof. It does not replace a
new full Source verification receipt, machine verification, final graph
validation or runtime behavior. Keep these artifact references separate.

The code projection intentionally owns no Class descriptors or persistent
roots. The companion metadata update must provide all changed Class/static
cells, init-map entries, literal slots, handler and dispatch data. It must also
refresh ConstructorInvoke and MethodInvoke site records: an old pending
initializer takes `(Context, argv)`, while a normal initializer takes
`(ClassDescriptor, Context)`. A newly selected Class can expose method-pending
sites that must retain real diagnostic definitions. A no-work Class gets its
original descriptor and null initializer pointer; it needs no invented no-op
initializer. The final graph must resolve every actual code import exactly
once and remove only obsolete diagnostic definitions.

The initial real replay covered the RSA public-key source extension: 15 added
original Code records, 5 Classes, 44 compiler procedures, ordinary roots
29275 to 29286, 5 Class literals, 11 dispatch sites, 5 dispatch tables and 5
handler tables. Its source output matched the frozen actual and canonical ASM
byte for byte. The previous 81477 Code records and 220046 function hashes were
preserved. Four ordinary method-pending symbols remained explicit; this was
not a claim that every public-key branch or the game had executed successfully.

`scripts/assembly-data-symbols.py` provides a shared symbol inventory for the
companion metadata projection. It scans canonical LF source once and returns
definitions, references, PUBLIC declarations and EXTERN declarations. Both
cross-object export and sorted import generation use the same inventory.
Unsupported declarations split across physical lines are rejected explicitly,
including cases exposed by removing an EXTERN line. Results are local to one
call; the API keeps no cross-call input or verification cache.

The four symbol sets matched the historical predicates on the actual 69.8 MB
metadata source. A subsequent full output replay matched the actual old
algorithm's source bytes, export requirements and sorted imports exactly.
Measured inventory scans took about four to five seconds; this is build-tool
performance evidence, with no game-runtime performance claim. The accompanying
regressions cover original set semantics, cross-line rejection, shared export
and import decisions, canonical input and isolation between calls.
