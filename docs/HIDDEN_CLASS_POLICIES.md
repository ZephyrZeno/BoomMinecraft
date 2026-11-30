# Hidden definition policies

`hidden_class_define_v4.asm.inc` adds HDCP256 ABI4 policy checks. The pure
`hidden-class-policy-source.py` renderer composes it with a privately renamed
copy of the complete original ABI3 implementation. ABI1/2/3 requests continue
through that original delegate. Their lookup, ClassData layout, bootstrap
loader/module, null domain, flags10, name, D0 and initializer rules remain intact.
`hidden-class-bank-policy-source.py` separately projects the source-bound bank
data and validates the captured profile. It allocates no namespace identities;
runtime Class/member metadata and compiled original Java Code are separate inputs.

ABI4 retains TemplateRow32, Slot64, Bank128 and Record128. Pool Q208 points to
one Policy64 per template; D216 is its count, D220 is64, Q224 is the existing
CLPD64 query pool, and Q232..255 are zero. The query pool must share the exact
JCLS, Access, heap-cell and RTYP pointers and full type capacity with this pool.
No protection-domain publisher or additional native root bank is introduced.

Policy64 contains these fields:

| Offset | Field |
| --- | --- |
| D0/D4 | Profile and canonical lookup TypeID |
| D8/D12 | Registered loader/module root indexes |
| D16/D20 | Exact definition flags and initialize mask |
| D24/D28/Q32 | ClassData mode, type and nullable normal layout pointer |
| D40/D44 | New Class flags and nullable-initializer policy |
| D48/D52 | Static root cells and source method count |
| Q56 | Reserved zero |

Profile1 retains the original LambdaForm contract, including typed nullable LF
ClassData, a real initializer and one D0 static root. Profile2,
`caller-sensitive-injected-invoker`, supports the captured two-entry zero-field
InjectedInvoker shape. It requires flags3, initialize=true, a source-bound
nonbootstrap lookup, registered nonnull loader/module identities, nonnull PD
equal to the unchanged shared query of that lookup, and ClassData exactly equal
to the canonical lookup Class. The PD comparison occurs before bank locks or
identity reservation. Its static root count is zero. A real NULL initializer
needs no failure cell; a nonnull initializer still requires a failure-root cell.
Initialize=true always calls the original Context32 initializer state machine,
including its NULL-initializer path to state2.

The raw Classfile name and definition name are separate source facts. The full
Classfile bytes are matched exactly; the requested name is checked against the
template's explicit NameSpan16. InjectedInvoker requires a nonnull requested
name. Repeated raw bytes for different caller domains are searched using the
complete bytes/name/lookup/loader/module policy tuple. An earlier nonmatching
policy consumes no identity and does not hide a later matching template.

ClassData is published before initialization. The existing canonical Class
roots, registered loader/PD roots and MHRO Scratch32 input roots protect objects
across callbacks. All native owner and bank leases leave through the original
finally protocol. Failure does not become a successful definition.

Run the pure composition guards with
`D:/Dev/Python312/python.exe tests/hidden_class_policy_source.py`.
The native component matrix uses controlled normal metadata and initializer
callbacks with real ASM Class creation, shared PD queries, GC and four OS
threads. It covers old ABI delegates, distinct definitions, request/metadata
rejection without reservation and complete pending Context preservation. It
does not execute the captured Java methods, prove caller-sensitive invocation,
implement hidden-class unloading or establish complete Minecraft startup.
