# Original Reflection.areNestMates native

`native/providers/class_nestmates.asm.inc` implements a read-only query for two
canonical Class mirrors with complete source-validated effective nests. It uses
the original MHRM ClassRecords64 and JCLS reverse index. It does not infer nests
from a dollar name, enclosing class, access-domain alias or package alone.

The JNST64/1 readonly pool contains:

| Offset | Value |
| --- | --- |
| D0 / D4 / D8 / D12 | magic `0x54534e4a`, ABI 1, bytes 64, record bytes 64 |
| Q16 / Q24 / Q32 | exact MHRM512, JCLS144, RTYP ABI2 pointers |
| Q40 / Q48 / Q56 | exact global heap-cell pointer, source epoch, zero |

`boom_class_nestmates_service(Context32*, argv{left,right}, pool, operation0)`
checks these pointer/capacity/epoch joins. `boom_java_class_typeid` supplies the
unchanged normal-layout, heap, reverse-index and canonical-root admission. A
private copy of the original MHRM Class-domain helper additionally validates the
input mirrors' actual loader and module identities. The source renderer proves
the complete helper inverse and never imports an old private symbol.

The represented TypeDesc kind is read from JCLS.Row48.Q0: kind 1 is an ordinary
class, including Object, and kind 2 is an interface. Both are InstanceKlass
metadata. Kind 0 is primitive/void and kind 3 is an array; Class mirror flags
at Row48.D24 are not this type classification.

The current effective nest is validated before the target nest. Both require
source usable/status 1, an in-range complete host, a self-consistent host row,
and matching defining loader/runtime package. The boolean compares the two
original effective host IDs. Hidden nestmate host metadata comes from its
admitted definition policy, independently of Java caller identity or private
access aliases.

Incomplete/invalid nests currently represented by source status 2 are explicit
unsupported boundaries (Context kind 20). The original JVM can resolve missing
hosts, propagate VM errors, or fall back to self after non-VM validation errors;
this closed source domain does not emulate those unresolved paths. Malformed
metadata fails with kind 7. Pending/opaque Context inputs remain intact.

The raw native's admitted inputs are nonnull instance Class mirrors. Defensive
NULL/primitive/array rejection does not claim the original JNI assertion/error
semantics. Original public `Class.isNestmateOf` and `getNestHost` Java shortcuts
are retained rather than implemented by this native service.

The service does not allocate, initialize represented Classes, resolve/load a
Class, call Java, write managed fields, or add roots. Its only runtime import
is the public canonical Class type-ID helper. The original normal native
façade for UID 117034/Class 12445 remains separate: it initializes the declaring
Reflection Class and uses the standard trace/native-leaf adapter with the
original Frame32 flags 32 and Code0 identity. No original native declaration is
given a fabricated Java body.

`scripts/class-nestmates-source.py` validates the original raw Reflection
Class, slot 21, static-native access `0x109`, stable IDs, descriptor, annotations
and absent Code; it emits the service/ROM and standard façade. Run its source
contracts with `python tests/class_nestmates_source.py`. Source/machine/native
component admission and actual game behavior are separate validation stages.
