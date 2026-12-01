# Original UI uniform capture Source contract

This candidate closes the **uniform-value slice** of the original1.21.1 client
`gfn` declared slot18 and its `faz` upload provenance. It produces a Source
model and controlled CPU input bytes for the existing667 ABI1 writer. It does
not produce an ASM adapter, read a Java object, publish a Ready snapshot, record
a draw, select a pipeline, or invoke OpenGL/Vulkan. No runtime IDs are allocated.

The first implementable adapter slice is `rendertype_gui`'s two matrices and
ColorModulator on the genuine render thread. It requires no texture or fog
resolver. The same source model describes all seven existing667 programs;
their actual Java registry, readers and draw-state admission remain blocked.
This recommendation is a development order, not an observation that this
program was the first executed client draw.

## Original input and operation identity

The original client JAR is26,836,906 bytes, SHA256
`499f6897d1837516680f3114072d8106e11c9adcd933fe5cf051b551089b0c99`.
JOML1.10.5 is the explicit locked712,082-byte library, SHA256
`cac9f22f83a7aa33eebda73c16ff5261e3cb4911b6bafcf4c79ea486099d0c9a`.
The CLI uses these existing lock entries and small retained source subset,
not an old client result ZIP, server catalogue, launcher account or session.

The unchanged664 API reparses its22 resources/11 Classes and complete Java
uniform supplier model. The unchanged667 API derives and compares the entire
uniform contract. New analysis parses original `fbl`, `fav`, JOML `Matrix4f`,
`MemUtil` and `MemUtil$MemUtilNIO` from the locked archives. Each model record
contains Class size/SHA, archive identity, declaration ordinal, descriptor,
access, Code size/SHA, original instructions and CP member symbols.

| Original declaration | Code identity | Relevant original operation |
| --- | --- | --- |
| `fbl` slot9 `a(Matrix4f,Matrix4f,gfn)V` |29B, `0138e978…` |PC0 thread query; PC10 indy/PC15 queue; direct branch PC25 |
| `fbl` slot14 replay lambda |22B, `7d7b260a…` |PC6 and14 copy the two matrices **when replay executes** |
| `fbl` slot10 `b(Matrix4f,Matrix4f,gfn)V` |29B, `95e4dbd5…` |PC13 gfn defaults;17 apply;21 draw;25 clear |
| `gfn` slot18 `a(fbn$c,Matrix4f,Matrix4f,fam)V` |270B, `7a3177a2…` |Original per-draw uniform source |
| `faz` slot33 `a(Matrix4f)V` |23B, `91de3ca3…` |PC5 position(0),14 Matrix4f.get,19 mark-dirty |
| `faz` slot38 `k()V` |83B, `6a75474a…` |mat4 branch PC74 literal false,79 glUniformMatrix4 |
| JOML Matrix4f slot182 `get(FloatBuffer)` |14B, `0cabdc09…` |PC5 current position,9 MemUtil.put |
| JOML NIO slot1 `put0(Matrix4f,FloatBuffer)` |141B, `a073ce0a…` |Sixteen exact absolute indexed stores |
| JOML NIO slot2 `putN(Matrix4f,int,FloatBuffer)` |171B, `28ca73b0…` |Same stores at base+index |

The selected client namespace remains the650 domain: class capacity60,279,
method capacity601,772, type capacity123,645, field capacity236,692 and original
Object[]64,876. These are Source identities, not a selected client machine
domain. Existing server Object[]58,257 and server field offsets cannot be used.

## Seven-program selection and required values

Program selection must come from an issued original shader-object registry row.
It binds the original `ges` slot13 publication, program resource identity,
validated Source key, resource/reload epoch and shader-object generation.
Vertex format alone cannot distinguish gui, gui-overlay and position-color.
An unrecognized/reloaded shader cannot inherit the last program or a default.

|667 local ID|Program|Original ges field / publish PC|Required inputs|667 input / snapshot bytes|
|---|---|---|---|---|
|1|rendertype_gui|aQ /63|matrices and color|160 /176|
|2|rendertype_gui_overlay|aR /77|matrices and color|160 /176|
|3|position|P /91|matrices, color and all fog|188 /224|
|4|position_color|Q /105|matrices and color|160 /176|
|5|position_tex|R /119|matrices and color|160 /176|
|6|position_tex_color|S /133|matrices and color|160 /176|
|7|rendertype_text|aD /147|matrices, color and all fog|188 /224|

These IDs are the existing667 local ABI, not Java Class/method IDs. A registry
resolve operation is not supplied by this Source candidate. Generations in the
tests are controlled reference values, not real runtime registry leases.

|Value|Original gfn field read / setter PC|Actual value source|667 byte offset|
|---|---|---|---|
|ModelViewMat|b /47 /51|local2 Matrix4f|16|
|ProjMat|c /62 /66|local3 Matrix4f|80|
|ColorModulator|f /77 /83|getShaderColor PC80, four float32 values|144|
|FogStart|j /111 /117|getShaderFogStart PC114|160|
|FogEnd|k /128 /134|getShaderFogEnd PC131|164|
|FogColor|l /145 /151|getShaderFogColor PC148, four values|168|
|FogShape|m /162 /171|getShaderFogShape PC165; fav.a()I PC168|184|

The model retains the preceding IFNULL guard for every field. If a required
field is absent, this finite adapter rejects instead of skipping it, invoking
an additional getter, reusing an old value or supplying JSON defaults. It must
not reinterpret an original nullable skip as a complete667 packet. The getter
Classes use genuine `assertOnRenderThread` calls before static field reads.

Color and fog arrays require exactly four captured binary32 lanes. There is no
color clamp, alpha pre-multiplication or loss of signed zero. FogShape is the
original `fav.c` integer: original SPHERE0/CYLINDER1 name/value pairs are derived
from the enum initializer and getter, rather than treated as float bits. The
667 writer itself accepts wider signed32 shapes; this Source profile is narrower.

## Matrix order is established from this locked library

The finite symbolic evaluator follows only the actual NIO local loads,
integer indices/add, sixteen Matrix4f scalar getter calls and FloatBuffer.put
calls. Each getter is separately checked to return the same-named float field.
Both zero-position and arbitrary-base overloads derive this exact sequence:

```text
offset0..3:   m00 m01 m02 m03
offset4..7:   m10 m11 m12 m13
offset8..11:  m20 m21 m22 m23
offset12..15: m30 m31 m32 m33
```

Here the first index is the column and the second the row. The absolute stores
do not advance FloatBuffer.position. `faz` explicitly sets that position to0
and later passes transpose=false. The official
[JOML1.10.5 Matrix4f API](https://joml-ci.github.io/JOML/apidocs/org/joml/Matrix4f.html)
agrees with this column-major contract.

This is not a license to memcpy a Java Matrix4f object or rely on Java field
packing/Unsafe layout. The future ASM reader needs actual client FMAP/AOT field
access for these sixteen logical values. The Source test does not execute the
JOML Unsafe implementation, FloatBuffer natives or a JVM. The controlled
reference takes **named raw binary32 bit lanes**, so an ambiguous row-major list
is rejected and nonsymmetric matrices expose any transpose.

The original `gfn` slot18 also assigns samplers and conditionally updates other
uniforms, then calls setupShaderLights. Its later apply/clear chain includes
original GL program, sampler and uniform-upload side effects. This uniform-only
contract does not fulfill that complete method or retain its GL calls as delivery
operations. A future adapter must explicitly replace the relevant original
front doors for this bounded program profile. Returning success from a skipped
GL upload or supplying fake GLCapabilities is not such a replacement.

## Coordinates are a separate pipeline gate

The uniform adapter copies the original matrices unchanged. It cannot both
claim those original values and silently pre-multiply a correction matrix.
All seven original vertex mains use `ProjMat * ModelViewMat * vec4(Position,1)`.
In this actual1.21.1 `position` and `rendertype_text`, fog distance is computed
by **`fog_distance(Position,FogShape)`**, not from ModelView-transformed Position.
The model verifies those function tokens. No older-version fog convention is
substituted.

Vulkan clipping precedes viewport mapping. A default Vulkan pipeline clips
depth to0..w, while the original GL projection convention is -w..w. Changing
viewport minDepth/maxDepth alone does not repair the different clip volume.
The required pipeline must choose and validate one of these paths:

- Query and enable `depthClipControl`, then use pipeline
  `negativeOneToOne=true` and its matching viewport depth mapping. This permits
  the original matrices and closed664 modules to remain unchanged. Extension
  presence or an existing Vulkan1.2 device is not an enabled-feature proof.
- Admit a new, separately identified projection or post-vertex profile with
  `z_new=(z_old+w_old)/2`. A projection implementation applies **C*P**, not P*C;
  for each column its row2 becomes0.5*row2+0.5*row3. It must leave original
  ModelView/Position/fog behavior intact and forbid applying the correction twice.
  No such transform is performed by this candidate or667.

Y orientation is independent from column order and depth. Vulkan's negative
viewport height can replace a shader Y negation when y is adjusted to the lower
edge. The target's original logical row/origin, texture coordinates, viewport
extent, scissor and front-face/culling state must agree exactly once. It is
not safe to transpose a matrix or globally flip every texture to make a sample
look right. Existing647's finite blit row policy does not admit all seven UI
programs. The public lower snapshot/device limits must authorize the actual
viewport; no opaque owner offsets may be read.

These boundaries follow Khronos
[vertex post-processing](https://docs.vulkan.org/spec/latest/chapters/vertexpostproc.html),
[VkViewport](https://docs.vulkan.org/refpages/latest/refpages/source/VkViewport.html)
and [depth-clip control](https://docs.vulkan.org/refpages/latest/refpages/source/VkPipelineViewportDepthClipControlCreateInfoEXT.html).
The tests include only algebraic endpoint checks, not pipeline/driver execution.

ColorModulator alpha is copied unchanged. Original shader alpha discard and fog
formulas remain the664 programs' responsibility. UI blend/depth/write-mask and
destination LOAD/alpha require their own original Java state proof. In particular,
647's blit-specific RGB-only mask cannot be copied as a universal UI policy.

## Proposed ASM operation boundary, not a delivered ABI

The model specifies a concrete four-argument bridge proposal:

```text
capture(Context32*, JavaDrawArgs40*, UIUniformAdapterPool192*, UniformOutput32*)
JavaDrawArgs40: shader, mode, modelView, projection, window (five original refs)
```

It does not remove an implicit receiver or add one. Output32 describes a leased
fresh snapshot pointer/size, expected local program, registry generation and
draw sequence. The new readonly Pool192 would hold a Source tag/client-domain
identity, genuine source-bound AOT thread/registry/presence/Matrix4f/getter/FogShape
readers, VM root-scope begin/end,667 writer and owner identities. Its exact
proposed offsets are in the model. They describe **new owned records**, not any
existing opaque owner layout. Root must review/freeze such an ABI before ASM.

Every needed AOT target and client physical domain is currently absent from
this candidate; the runtime capability mask is explicitly0. A callable adapter
must reject that mask. Controlled reference values do not count as callbacks.
No stub is allowed to return fake thread/registry/root success.

The intended sequence is: incoming Context kind or pending short-circuit;
validate the immutable Source/domain/thread/program/generation and every
required field; acquire real Java roots/leases; capture at most188 private
bytes; finally release roots while preserving the first complete Context32;
then call the existing667 writer with the fresh exclusive destination. If
earlier validation/getters/root cleanup fail, the destination is untouched.
The writer's own finite checks/atomic empty→writing→ready contract still applies.
This document does not establish the new front door's exception/GC protocol by
Source shape alone.

Capture occurs at original replay/default-uniform time. `fbl` slot9 queues a
lambda off-thread; its slot14 body makes the matrix copies when replay runs.
Capturing matrices/color/fog at queue insertion would move observations across
original state changes. The adapter is therefore a slice inside a real render
journal/replay integration, not a shortcut around that queue.

Each draw owns a distinct immutable snapshot; it cannot overwrite Ready memory.
CPU journal readers retain it until consumed. Device-specific UBO alignment,
upload/flush, descriptor/resource generations and submitted-completion pinning
are separate lifetimes. A snapshot is not a canonical current frame. A later
recorder must separately acquire the653 RecordGuard192/canonical Frame128;
original Window.flip remains the single later submit/present boundary.

## Implemented pure API and finite checks

`project(resources, shader_classes, client_context, bridge_classes, joml_classes,
uniform_contract, ...)` reparses the original Source and returns the bounded
mapping/requirements above. It performs no I/O and does not mutate inputs.
`capture_reference(model, selector, draw, getter_bits)` produces only a667
**input** packet, never a Ready snapshot. Callers must use a model returned by
the original-byte projection; an edited model/cache string is not standalone
runtime admission. CLI source proofs replay the complete original inputs.

The formal CLI takes existing664/667 Source proofs and the original client
lock. Output must be a fresh project-ignored directory. The13 pure groups cover
the original byte replay, both JOML store paths, all seven complete packets and
independent664 packing, missing/ambiguous matrices, absent/duplicate uniforms,
nonfinite/invalid bit lanes, exact fog enum pairs, same-format program confusion,
stale resource epochs and malformed generation values, wrong
Class/Code/entry/PC/profile/namespace, replay timing and
reload invalidation. There are74 rejected cases. No667 ASM call is included.

The first test attempt reached the final reload case and failed because the
test tried assigning a tuple element. Its failed preparation note is retained;
the correction uses a local list copy. Separately, the Source model wording was
corrected before freeze to the actual Position-based fog tokens. Fresh SourceB
and Source-testsB are the current references; SourceA remains superseded.

Remaining implementation work is finite: select the actual client domain,
generate the genuine field/getter/thread roots and program registry, implement
this uniform capture ASM slice, then separately admit coordinate/pipeline/state,
dynamic textures, current-frame recording and automatic startup. The source
candidate is not original Java execution, a client GUI frame or full game startup.


## Formal publication

The formal API retains the complete direct inputs reopened by its shader,
uniform and client-subset loaders, normalizing each to an explicit size/SHA256
reference and rejecting conflicting identities. All those references are checked
again before the Source verification is written. This extends dependency
accounting without changing the pure projection or controlled capture reference.
The formal tests add one dependency-coverage group to the13 candidate groups;
the candidate's74 rejection cases retain their original scope.

Publication still supplies no ASM capture operation, actual client namespace,
AOT callback, program registry, texture lease, pipeline or original draw.
The proposed ABI and capability mask0 remain design records.


Formal-path validation passed all14 Source groups and74 rejection cases. The
entire254793-byte model and all seven controlled input/payload digests equal
the candidate. Pure projection and capture-reference functions are unchanged;
only live dependency accounting and its coverage check differ. No assembler,
snapshot writer, Java callback, shader compiler, Vulkan device or guest ran.

| Ignored artifact | SHA256 |
| --- | --- |
| `.boom/vulkan-ui-draw-adapter-publication-v676-a/formal-source-a/model.json` | `ae1a0094a8c66081a19463d37f140ed00a554e8e27216b757d56e202d822a18b` |
| `.boom/vulkan-ui-draw-adapter-publication-v676-a/formal-source-a/verification.json` | `b60a495c2702328ff69236707e7bbf754185979d819082ce059ba655a61b1d0f` |
| `.boom/vulkan-ui-draw-adapter-publication-v676-a/formal-tests-a.json` | `40c027d5e2abad9964ab8e5264e39558cd95e5ee91791659b774e75ed2f798bb` |
