# Client Java matrix values for the Vulkan adapter

The new assembly entry `boom_vulkan_java_matrix_read_v1` reads the sixteen
logical float32 fields of a real managed `Matrix4f` or `Matrix4fStack` into
exclusive native 64-byte scratch. This is the first implemented Java-object
value reader for the proposed GUI uniform adapter. It does not call the JOML
getters or draw a frame.

The Source producer reopens the locked original client/JOML archives and
preserves the client namespace. It uses the original field identities and
complete receiver-specific field maps, not server offsets or a copied Java
object body. The base class has a 68-byte scalar payload; the subclass has an
80-byte payload with an 8-byte reference prefix. Its inherited matrix fields
therefore start at byte8 rather than byte0. Sixteen generated FMAP procedures
retain both actual receiver cases and call the real runtime field-address
validator.

The reader first checks the whole incoming Context kind/pending state, output
extent, metadata and current heap. Heap membership precedes object-header
reads. RTYP admits only the two actual matrix types; a real heap object of an
unrelated client type is rejected. Each lane address is checked before it is
read. All sixteen lanes enter private stack scratch before the caller's output
is written. Failures preserve the output and first error. Output cannot
overlap Context, the managed heap/worklist, or the reader's metadata.

Values are copied as raw bits: NaN, infinity, signed zero and arbitrary finite
lanes are retained. There is no transpose or floating-point arithmetic. The
existing uniform snapshot writer remains responsible for its separate finite
input policy. This reader requires live, stable objects and a quiescent heap;
it supplies no lease acquisition or atomic snapshot of concurrent Java writes.

## Actual validation

The actual/canonical 17181-byte assembly pair, complete COFF, one linked DLL,
all typed relocations, section permissions and the complete 12-byte exception
table were checked. Independent review decoded all sixteen private FMAP
procedures and their original record/runtime targets. The six-public-symbol,
three-runtime-import envelope and the exact 7-push/128-byte unwind were closed.

The first build completed two ML invocations, then its checker rejected a
normalizer API mismatch before LINK. The old plan, objects, logs and failure
remain frozen. A complete builder Source inverse and independently repeated
symbol checks enabled a recovery plan with zero ML and one LINK. Neither
object was regenerated.

Seven Source groups with eight negative mutations pass. Seven native CPU
groups make 34 real reader calls through the assembly heap, object allocation
and field maps, plus one real quiescent collection. They check both receivers,
subclass reference retention, raw special floating-point values, later field
updates, foreign heap/host-pointer rejection, full Context preservation,
output aliases, and rejection of a freed object. Test setup uses controlled
objects allocated by the real runtime; it does not execute Java constructors
or claim observation of a real Minecraft draw.

| Ignored receipt | SHA256 |
| --- | --- |
| `.boom/vulkan-java-matrix-v713-a/source-a/verification.json` | `9f03fc5f7ec38901601704ae48010d9c74f84dbb699aa4e602495c29042c7970` |
| `.boom/vulkan-java-matrix-v713-a/source-tests-a.json` | `8bddd35b467a5ce9d4391ad86abb5226295fe15bbdda237f997bca813b641aab` |
| `.boom/vulkan-java-matrix-v713-a/machine-b/verification.json` | `8a7dd5e0a0b1d7582324aa4c01e74c76c375af49e26a7e5d06baba2836863200` |
| `.boom/vulkan-java-matrix-v713-a/machine-b/native-a.json` | `6295311c0c78e36be7c9816e1a01f81ea012e72ff3dd16753b23c99926fbf543` |
| `.boom/vulkan-java-matrix-independent-review-v713-a/review-a.json` | `8e92b11b9b8ff0fced538bc7c22a0662f799fe73602cb424e5196af53140aef1` |

Formal tools are `scripts/vulkan_java_matrix_source.py`,
`scripts/vulkan_java_matrix_build.py` and the two matching tests. The builder
prepares by default; machine/native execution are explicit developer stages.
Original inputs and generated outputs remain ignored. The retained Source
mapping preserves needed small client metadata when historical build targets
are removed by the separate manual cleanup script.

## Remaining GUI and game work

The reader is not wired into original `gfn` execution. Two-matrix/color capture,
required-uniform presence, shader-object/resource generations, real render
thread ownership and VM root scopes remain to be joined. No program registry,
texture resolver, GUI packet, Vulkan command or GPU operation occurs here.
The existing independent GPU/coordinate receipts keep their earlier scopes.
The current 389-object original-entry image is unchanged and has no graphics
objects. Full original Main, client and world startup remain incomplete.
