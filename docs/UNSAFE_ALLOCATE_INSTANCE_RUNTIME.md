Unsafe.allocateInstance execution uses a canonical Class mirror and the
existing source-bound class flags, initialization map, RTYP rows and normal
LOUT allocator. It checks instantiability before target initialization, then
allocates zeroed fields without invoking any constructor. Constructor existence,
visibility and UID do not restrict this operation. Missing layouts and genuine
pending class initializers retain their explicit boundaries.

The readonly UAIP192 pool and TypeID-to-actual-Row40 pointer index are generated
by the separate allocation metadata API. This runtime API accepts those
source-proven immutable inputs. It keeps the existing Frame32/Code0 native
identity and renders the committed trace adapter without changing reflection
availability, source verification receipts or Class initialization state.

An existing MHRO lease and at most two Scratch32 tokens protect inputs and Java
exception/message temporaries across callbacks. Owner heap-cell, canonical
epoch, JCLS and RTYP identities must match before Scratch allocation. Namespace
identity is source-bound by the readonly pool proof; the old owner/JCLS ABI has
no namespace scalar to query. No additional persistent root span is introduced.

Primitive/void errors use the original noarg InstantiationException constructor.
Interfaces, abstract classes and java.lang.Class use the original Class.getName
and original String constructors, with real exception_set32. Null Class is a
defensive native-entry rejection: original JNI resolve_non_null does not define
a safe Java null-Class result. Array exception message equivalence to the
original VM external_name has not been established and is separately reported.
The source policy is the original RegisterFinalizersAtInit=true default; this
allocation performs no constructor-time finalizer registration.

The service and native facade have actual/canonical complete COFF equivalence.
Native fixture and actual Main observations are recorded separately and are
not implied by this source publication. Controlled exception callbacks do not
prove the original Java constructors or message contents. This feature does
not claim complete vanilla startup, dynamic class loading, automatic GC,
reflection access expansion, or arbitrary unsupported native services.
