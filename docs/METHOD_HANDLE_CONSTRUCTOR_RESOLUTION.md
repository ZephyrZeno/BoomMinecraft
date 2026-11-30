# Symbolic constructor resolution

`native/providers/mhn_constructor_resolve.asm.inc` adds an independent
`boom_mhn_constructor_resolve_external(Context32*, argv, registrationPool)`
provider. The four original argument slots are MemberName, caller Class or NULL,
lookup modes, and speculative boolean. Other member kinds and unresolved REF7
inputs delegate to the existing invokeBasic/virtual/static/field chain with the
original arguments. The existing VMInfo provider remains unchanged.

`scripts/method-handle-constructor-resolve-source.py` supplies `project`,
`render_rom`, `render_runtime`, and `routing_assembly`. `project` consumes an
explicit original primitive Void source view and source epoch. The enclosing
compiler source model must bind these to the admitted type catalogue. Rendering
alone does not admit a namespace, native execution, or a callable target.

The readonly MHCR64/1 pool contains:

| Offset | Value |
| --- | --- |
| D0 / D4 / D8 | magic `0x5243484d`, ABI 1, bytes 64 |
| D12 | original Void type ID |
| Q16 | exact existing MHRM512 |
| Q24 | exact existing RTCN provider |
| Q32 | exact existing MHCI96 constructor authority |
| Q40 | source epoch |
| Q48 / Q56 | zero |

RTCN ABI1 has its existing **160-byte header**, ClassIndex16 ranges and Row80
constructor records. The resolver neither copies these rows nor treats them as
NMTH144 normal-method records. A declared holder may exceed MHRM's signature
type prefix; its identity is checked against the separate Class capacity.

The lookup requires `<init>`, a normal MethodType returning canonical Void, and
full parameter descriptors. It scans only that holder's constructor range.
Duplicate matches, unknown signature types and unsupported source domains fail
closed. Source access/nest checks precede caller-loader constraints; the actual
MethodType's canonical Class IDs must then equal the selected parameter IDs.
The target holder's Class mirror is loaded, with no target initialization.

The constructor interner receives the actual Row80, original declaration UID
and canonical flags `0x07020000 | (modifiers & 0x1dff) | CallerSensitive`. It
publishes into the existing Record128/RMN domain and 8192-cell root bank. Native
resolution returns canonical REF7, matching the original constructor-resolution
source. The original Java allocator subsequently creates its REF8 view. Existing
resolved REF7/REF8 views must refer to the same native record and source row.

Only MemberName's clazz, method and canonical flags are published. Its original
name, type and **resolution** fields remain unchanged. A symbolic MemberName's
resolution sentinel can reference an earlier MemberName after Java's shallow
clone; neither NULL nor self is required. Original Java Factory code owns
clearing that field after successful resolution.

An owner lease and a registered Scratch32 root pair retain MemberName/caller
before any RMN initialization or typed-error Java callback. MemberName retains
its MethodType, name and declaring Class transitively. A second Scratch32 pair
protects exception/message construction. Finally releases error scratch, input
scratch and owner lease in that order. Pending errors and opaque Context VM-plan
fields are preserved. No owner lock is held across Java callbacks.

The independent object imports only public APIs. Four private MHRM validation,
object, Class-domain and access helpers, the descriptor-text helper, and the
rooted invokeBasic exception helper are source-projected into it with a private
`mhcr_` prefix. Each complete helper has a reversible source transformation.
The exception helper's stack operands additionally move to this service's
registered error-scratch offsets. Original providers and their PUBLIC visibility
remain unchanged.

Resolution initializes/allocates only the original zero-field RMN when needed.
It never allocates a constructor receiver, calls target Java, or initializes the
target holder. Row80.Q40 is a generic-signature pointer, not a callsite. Later
constructor execution independently uses the admitted NIVK Row16/CINV chain,
where CINV.Q40 holds the real raw constructor entry. Metadata resolution does
not establish entry readiness or eliminate an invocation pending boundary.

Run the source contracts with
`python tests/method_handle_constructor_resolve_source.py`. The renderer CLI
accepts `--model` and a fresh ignored `--output`. These checks cover source
composition/refusal boundaries; native heap, callback/GC, threading and linked
ownership verification are separate acceptance stages.
