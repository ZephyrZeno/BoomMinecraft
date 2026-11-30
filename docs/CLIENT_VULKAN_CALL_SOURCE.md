# Client Vulkan call source admission

`scripts/client-vulkan-call-source.py` validates a finite Minecraft Java 1.21.1
client source chain and emits a source manifest. It generates no assembly,
native target, capability object or executable call adapter. Successful source
validation always leaves `runtime_admitted` and `full_game_ready` false.

The retained input covers 21 original Classes, 172 declared methods and all
1,078 ordinary invocation instructions (opcodes 182 through 185) in those
methods. The generator separately derives 39 invokedynamic instructions and
their original bootstrap handles/arguments, preserving unresolved source
linkage requirements. A separate finite chain selects
15 method nodes and 73 call sites from client entry, Window construction and
render tick through RenderTarget blit, original GL draw declarations and the
later Window flip. This is a bounded source inventory, not a transitive client
closure or evidence that those methods executed.

## Namespace and source authority

The profile is `minecraft-1.21.1-client-blit-source-v1`. It locks the original
client JAR SHA-256
`499f6897d1837516680f3114072d8106e11c9adcd933fe5cf051b551089b0c99`
and client catalogue/source epoch. Every selected Class is parsed from its
original locked archive. Declared method ordinals bind the original numeric
method IDs; descriptors, access flags, Code SHA/length, PC, opcode and CP member
are checked against the actual bytes. Exact target declarations are recorded
when present in the supplied source Classes. A symbolic invocation owner does
not prove an actual receiver, virtual dispatch target or machine entry.

| Identity | Client source domain |
| --- | --- |
| Class capacity | 60,279 |
| Method capacity | 601,772 |
| Runtime type capacity | 123,645 |
| Field capacity | 236,692 |
| Object[] | 64,876, bootstrap component Object 4,591 |
| client Main | Class 53,672, main method 521,781 |

The existing server-derived executable uses a different namespace. Its
Object[] 58,257 and server Main IDs cannot be substituted here. The historical
source comparison found 16,913 identical bootstrap Classes with identical
declared method IDs. The model permits reusing that **source fact** and
explicitly rejects a claim of complete machine equivalence. Layouts, arrays,
frames, field maps, selected entries and pool domains still need their own
client integration proof.

The retained small source subset contains original catalogue rows, a compact
method/call inventory and the finite chain. The finite profile pins canonical
projections of the 21 Class identities/declarations, 172 method selections and
15 node/instruction selections. Altering IDs together with their references
therefore cannot manufacture a valid client namespace. The CLI checks the
subset artifact, opens original archives from the explicit client lock, and
parses Class bytes again. It does not read a historical Class-result ZIP, ASM,
OBJ, complete batch summary or runtime metadata index.

Extraction provenance may retain old cache paths and digests as historical
records; they are not replay dependencies. The original client-v109 candidate
cache is in an existing manual cleanup plan. Keeping the explicit small subset
avoids depending on that cache. This tool never runs cleanup or changes that
plan. Original resources and retained subsets belong in ignored project data,
not in Git.

## Pure projection and CLI

```python
project(namespace, class_rows, raw_classes, method_specs, finite_chain,
        shader_inputs, *, profile=PROFILE, policy=None,
        transform_chain=(), resource_epoch="original-pack")
```

`project` consumes data and bytes already supplied by its caller. It performs
no file I/O, starts no tool and does not mutate its arguments. Class rows retain
the original catalogue format, including `origin`, `fields` and `method_ids`.
Method specs carry `client_ClassID`, `client_method_UID`, `declared_slot`,
descriptor/access, Class and Code hashes, and the complete original calls.
Finite-chain calls use PC, opcode, CP and the full symbolic member descriptor.
All emitted method and call-site runtime admission flags remain false.

`shader_inputs` contains the explicit original JSON, vertex/fragment GLSL,
six original Class byte arrays and the closed 641 source shader model. The
installed `vulkan-shader-source.py` rules are replayed; no shader compiler runs.
The profile pins the previously source-derived quad/format/index contract and
joins its six Class hashes and original RenderTarget Code. This is source model
validation, not independent SPIR-V validation or a GPU draw test.

The CLI input manifest uses schema `client_vulkan_call_inputs_v1`, the profile,
and three artifact references: `client_lock`, `source_subset`, `shader_model`.
Each reference is `{path, digest: {size, sha256}}`. The subset uses schema
`client_vulkan_original_subset_v1` with `namespace`, `class_rows`, `methods`
and `finite_chain`. Optional manifest fields are `policy`, `transform_chain`
and `resource_epoch`.

```powershell
python scripts/client-vulkan-call-source.py --input .boom/my-client/input.json --output .boom/my-client/source-a
python tests/client_vulkan_call_source.py --input .boom/my-client/input.json --receipt .boom/my-client/test-a.json
```

Outputs must be fresh paths under this project's `.boom`, `target` or `dist`.
The CLI writes `model.json` and `verification.json`, including complete live
input references and before/after digest checks. It emits no runtime symbols.
Tests without `--input` run structural guards and explicitly skip original
resource cases; such a run does not replace the original-input validation.

## Finite draw and frame requirements

The selected original method is `ezv.e(IIZ)V`, declared slot 17, original Code
SHA-256 `86295aba6ba45ceb64eecfa3a7ed5e6dc6acac6510161816aec92840ea214ae2`.
The public two-argument wrapper supplies boolean true. The accepted policy is
precise:

- Original `blit_screen`, four POSITION float3 vertices with stride 12,
  six indices `[0,1,2,2,3,0]`, set 0/binding 0 `DiffuseSampler`.
- RGBA8_UNORM, nearest/clamp/base-level sampling, original logical bottom row,
  negative-height viewport, no depth test/write and blending disabled.
- RGB writes only; destination alpha and existing RGBA contents require a
  genuine LOAD/content/layout proof. The adapter may not add a destination
  clear. The source boolean-false blend-inheritance branch is unsupported.
- Recording into the caller's public current child/FrameLease. The later
  original `RenderSystem.flipFrame` swap call at PC 13 owns the single frame
  submission/presentation boundary. A source blit cannot also present.

Window source validation retains the six original OpenGL hints and the exact
create/make-current/capability/query PCs. The manifest records a required
`GLFW_CLIENT_API=GLFW_NO_API` source adaptation as **not applied**. The discarded
`GL.createCapabilities` return at PC 431 does not erase TLS, native function
lookup or later capability query effects. The generator never returns a fake
GLCapabilities object or supplies an OpenGL fallback.

The existing 647 renderer owns begin/end/initialization clear/present and uses
an immutable uploaded texture. Its component draw cannot be substituted for
the original Java blit or followed by a second original swap. Required future
interfaces are a public record-only renderer operation, a real logical
attachment/texture lease and destination LOAD/alpha evidence. The original
Java texture integer is never treated as a Vulkan handle. Opaque lower fields
are not an adapter interface.

## Capability and invalidation gates

Every model lists nine blocked requirements: a selected client image namespace;
original Window operation-site admission; actual AOT Java callbacks and VM
roots; NO_API/capability side-effect adaptation; dynamic logical resources and
texture leases; a record-only current-frame bridge; destination LOAD/alpha;
the other seven preloaded UI programs; and automatic launch preparation.
Current 638 production callback mask remains zero, and the generated model
does not claim its 130-cell root span is registered in an actual client VM.
Caller-supplied cached-assembly readiness cannot bypass these gates.

The source cache key includes namespace/capacities, all original Class and
Code identities, selected CP instructions, source shader model, ordered
transformer/version identity, resource-pack epoch and sampler/state/coordinate
policy. This finite original profile accepts only identity transforms;
changed output Class bytes require a newly validated source profile. Resource
reload or transformer version changes invalidate the source key even when
the current source bytes are unchanged. Actual SPIR-V compiler/validator tool
identities remain the separate 641 build manifest's responsibility.

The model also declares the required dynamic resource cache key: source key,
namespace, reload epoch, public device generation, logical resource generation,
content/layout/view generation, and destination/sampling policy. A current
FrameLease must be validated per recording and cannot be cached across frames.
Device loss/reopen, deletion/reallocation, content replacement and destination
generation changes invalidate the related resource entries. The dynamic
registry and these runtime checks are requirements, not implemented services.

The first executable follow-up is a versioned ASM logical-resource/borrowed-
texture and record-only frame bridge, alongside genuine callback source-site
admission and NO_API capability-consumer replacement. Selecting/linking the
actual client domain and the remaining UI program support are still required
before claiming an original client frame. This source-only stage performs no
ML/LINK, native/GPU test, Guest run, login or launcher-account access.
