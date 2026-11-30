# Static signature-polymorphic native regression

`tests/method_handle_link_static_native.py` exercises the source-bound mode3
`linkToStatic` frontend with the real published signature-key owner, signature
bridge, and typed Static production backend. The explicit candidate contains
only the frontend object; compiler support owns its independent Site64 records.

The current supported domain is canonical Object or exact I user arguments,
Object result, and a trailing real MemberName control operand. The implicit
MethodHandle receiver used by invokeExact is absent. No key is auto-published.

The smoke suite has 3 groups/4 requests; boundary has 10 groups/65 requests.
Together they cover existing LIM-to-L publication, declaration order and I bits,
normal reference/null results, Context32/pending preservation, caller/shape and
same-domain pointer guards, Class initializer failure, four OS threads, and real
GC inside both initialization and the target followed by root-withdrawal reclaim.
Python changes only controlled VM metadata. Managed MemberName fields use ASM.

The raw entry and Class initializer are controlled ASM callbacks. They do not
prove execution of original Java methods or complete game startup. Context+24 is
an EXVM pointer when the original Class-failure materializer consumes it; that
case uses the real unbound value zero. Incoming and target-pending cases retain
all 32 Context bytes, including their opaque values.

Use explicit `--production-candidate`, `--production-verification`,
`--fixture-verification`, and `--output`. Optional `--fixture-dll` and
`--runtime-dll` must have the exact digests recorded in the fixture proof.
`--native-verification` can repeat to bind sealed smoke/boundary receipts.
`--validate-inputs-only` validates these direct artifacts and exact helper ASM
without loading any DLL, assembling code, or recursively revalidating historical
Source/PE receipts. A real native run requires an external owned 45-second
process limit; select `--suite smoke`, `boundary`, or `all`.
