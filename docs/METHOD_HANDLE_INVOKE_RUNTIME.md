The full-type MethodHandle frontend uses MHFE160/1 and MHSI64/1 source-bound
metadata. invokeExact compares the complete canonical MethodType return and
parameter Class identities before reading form/vmentry; loader identity is part
of the canonical Class namespace. References are not treated as interchangeable,
primitive exact types are not reduced to basic sorts for this check, and the
MethodHandle receiver is absent from the declared MethodType parameters.

The prepared LambdaForm vmentry remains a normal MemberName/ordinary RMN.
The provider validates the existing owner Record128, exact NMTH144 row and
MHCT32 original entry/pending callback, checks the basic LF signature, runs the
normal InitMap/Class initializer and calls the original raw Java entry with
[MH,user arguments]. It introduces no new RMN identity/cache or persistent oop
span. Existing Scratch32 roots retain references across callbacks; finally
releases every token/lease and preserves original pending/opaque state. No
constructor-specific allocation or bypass of the original LF body is added.

On a mode1 mismatch, the default kernel builds a normal Class[] from source
canonical IDs, calls original MethodType.methodType47337 and
Invokers.newWrongMethodTypeException46271, and raises the returned real Throwable
through exception_set32 at the original invokeExact instruction. This path has
source/MHCT/entry authority and normal Class initialization checks; callback
failure and OOM retain their actual cause. The positive frontend does not
allocate an expected MethodType. Original Java callees may allocate normally.

The pure runtime renderer is scripts/method-handle-invoke-runtime-source.py.
assembly(kernel) renders the current WMT-capable kernel; an explicit false stage
can reproduce the separately supplied frozen historical A kernel, which rejected
mismatch with kind20. It cannot disable WMT in the current kernel. A and B each
replay their completed production ASM byte-for-byte. Metadata/CP source tools
remain separate; a Code0 erased varargs declaration is not a raw call target.

Independent native A tests cover ordinary LF raw entry, complete exact reference
and Z/I type discrimination, basic mode, pending Context, true root retention and
four OS threads. Independent B tests cover normal Type5094/44-byte/5-reference
Throwable materialization, controlled two-argument factories, GC during both
callbacks, failure/pending/OOM and finally. These controlled factory callbacks do
not claim execution of the original Invokers Java body or exact message text.
The original full Java factory chain and later native interfaces keep separate
integration scope. The actual A image reached original Holder45996 and stopped
at Unsafe.allocateInstance113266; no complete Minecraft startup is claimed.
