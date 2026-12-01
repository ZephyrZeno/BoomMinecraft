# Original `rendertype_gui` pipeline-state Source

This build-tool slice projects the locked Java 1.21.1 untextured GUI RenderType
into a finite Vulkan pipeline recipe. It complements the original shader Source
and gfn/faz uniform capture contracts. It creates no ASM, Vulkan pipeline, target,
Java callback, runtime class identity or ready capability. It executes no GL call.
The current server-derived executable is not used as a client runtime namespace.

The three formal files are `scripts/vulkan-gui-pipeline-source.py`,
`tests/vulkan_gui_pipeline_source.py` and this document. Existing 664, 667 and 676
files are inputs and remain unchanged. Original Classes/resources stay in the
locked client JAR, outside Git. The model stores only eighteen Class identities,
finite Code digests and necessary instruction/state rows. It does not copy a
client namespace or a complete bytecode translation catalogue.

## Actual source selection

Original `gfh` is RenderType, `gfg` is RenderStateShard and `gfh$b$a` is the
CompositeState builder. Mapping names aid navigation; Class/Code/PC/CP checks
use actual obfuscated bytes from client JAR SHA256
`499f6897d1837516680f3114072d8106e11c9adcd933fe5cf051b551089b0c99`.
No client method or Class IDs are allocated here.

`gfh.<clinit>` declared slot 108 creates GUI at PCs 1681..1720. It selects
`fbg.f` POSITION_COLOR, `fbn$c.h` QUADS, shader state `af`, translucent state `h`
and LEQUAL depth state `ay`. The shader Supplier at `gfg.<clinit>` PC872 binds
`ges.ap()Lgfn;`; its body reads `ges.aQ`. The maintained 664 preload independently
publishes the original `rendertype_gui` program to that same field. The profile
accepts only this program, not the similarly shaped GUI overlay.

The original vertex format is stride16: float3 Position at offset0 and normalized
unsigned-byte4 Color at offset12. There are no samplers. Set0/binding0 is the
144-byte original std140 block. The model joins the complete canonical 664 and
676 models and their client source epoch. It reuses 676's unmodified column-major
matrix/color capture into 667 local program ID1; this ID is a uniform ABI selector,
not a Java runtime identity.

## Forced effects versus inherited state

The selected setup callbacks have these effects:

| State | Original Source evidence | Finite Vulkan meaning |
| --- | --- | --- |
| Blend enable | `gfg.H()V`, slot36, PC0 `enableBlend` | Enabled |
| RGB factors | Same body, PCs3/6 enum field reads and PC15 `blendFuncSeparate` | SRC_ALPHA / ONE_MINUS_SRC_ALPHA |
| Alpha factors | Same body, PCs9/12 enum field reads and PC15 call | ONE / ONE_MINUS_SRC_ALPHA |
| Depth test | `gfg$d.b(I)V`, slot3, PC7 `enableDepthTest`, argument515 | Enabled |
| Depth compare | Same body PC11 `depthFunc(515)` | LESS_OR_EQUAL |
| Depth write | `COLOR_DEPTH_WRITE(true,true)` selects `gfg$q.b(ZZ)V`; true branch makes no `depthMask` call | Inherited, must be known |
| Color mask | Same true/true callback makes no `colorMask` call | All four lanes inherited, must be known |
| Cull enable | `CULL(true)` selects `gfg$c.b(Z)V`; true branch makes no `enableCull` call | Inherited, must be known |
| Blend equations, cull face/front face, primitive restart, logic/stencil | Not established by these finite GUI setup callbacks | Required external journal state or unsupported |

Each shard constructor's original LambdaMetafactory handle is checked. The first
Runnable is the exact static setup body. CompositeRenderType's setup/clear
Runnables in turn bind the original virtual `gfg.a()` / `gfg.b()` methods through
the ordered state list; they are not reclassified as static method references.

The factor mapping is a **static semantic mapping** from the source enum field
names to Vulkan factor names. Java enum objects and legacy GL integers are never
copied into Vulkan structs. In particular, alpha's source factor is ONE, while
RGB's is SRC_ALPHA. If the explicit inherited mask enables A, destination alpha
participates in the separate blend equation; it is not preserved by a fixed RGB
mask as in the standalone blit component. Vulkan independently defines color
and alpha factors, operations and component masks. See the official
[blend attachment contract](https://docs.vulkan.org/refpages/latest/refpages/source/VkPipelineColorBlendAttachmentState.html)
and [factor definitions](https://docs.vulkan.org/refpages/latest/refpages/source/VkBlendFactor.html).

The `resolve_reference` utility requires every inherited field explicitly. Its
first finite profile accepts known ADD color/alpha equations, disabled logic and
stencil, disabled primitive restart, and an explicit BACK cull mode/front-face
choice. It does not assume these are current runtime values. Boolean masks and
depth-write/cull enable can remain true or false according to the supplied
logical state. For example, RGBA produces mask15, while an explicitly retained
RGB mask produces7. Neither is an implicit default.

That utility returns `reference_only=true` and
`runtime_journal_authenticated=false`. A caller-provided render-thread flag or
epoch is a required reference input, not proof of a real AOT callback, OS thread,
VM root lease or authenticated journal. The emitted Source cannot grant readiness.

## Topology and draw/replay ordering

The source QUADS mode uses the actual RenderSystem `sharedSequentialQuad`
initializer. Its LambdaMetafactory target is `lambda$static$0`, whose six
IntConsumer events yield `[0,1,2,2,3,0]` for base vertex0. The symbolic pipeline
uses TRIANGLE_LIST with that proved quad expansion. This does not allow replacing
arbitrary mesh indices; a future runtime must consume the current mesh/index
buffer or the correctly generated sequential buffer. No toy geometry is emitted.

`gfh.a(MeshData)V` calls setup at PC1, BufferUploader at PC5 and clear at PC9.
Finite proofs retain CompositeRenderType's ordered callbacks, BufferUploader's
render-call branch, and the original VertexBuffer paths. At the real render-thread
replay point, preserve the sequence of gfn18 default-uniform capture, shader
apply, indexed draw and shader clear. The state and matrix/color capture must not
be moved to an arbitrary earlier off-thread enqueue. Window.flip owns the later
frame submission/presentation boundary; this recipe does not submit or present.

## Scissor, viewport and coordinates

`fhz.a(ScreenRectangle)V`, slot17, invokes `flushIfManaged` at PC1 before the
state change. It obtains framebuffer height and GUI scale from the original
Window accessors. The nonnull branch calls `RenderSystem.enableScissor` at PC89;
the null branch calls `disableScissor` at PC95. Preserve the managed condition,
prior geometry flush boundary and the rectangle stack's effective intersection.
The stack, object getters and window values still require actual client AOT and
rooted capture; this tool implements none of them.

The reference arithmetic consumes **already evaluated** `fms.d/c/g/h` results:
left, bottom, width and height. It computes the original fhz expressions:

```text
x = JavaInt(left * guiScale)
y = JavaInt(framebufferHeight - bottom * guiScale)
w = max(0, JavaInt(width * guiScale))
h = max(0, JavaInt(height * guiScale))
```

It does not infer `bottom` from top plus height and does not claim the unsupplied
ScreenRectangle getter bodies are closed. Java double-to-int truncation and
saturation are represented; the output remains a raw legacy-coordinate Source
rectangle. Zero-area rectangles stay zero-area.

`RenderSystem.viewport(IIII)V`, slot40, forwards its four original integer
arguments to `_viewport` at PC4. This setter is source-bound; the complete
resize/window/current-target provenance of its arguments remains unclosed.
Neither this setter nor the scissor formula authorizes a Vulkan origin conversion.

The output never changes matrix components, shader position expressions, clip Y
or clip Z. A future pipeline must choose the actual target row convention and
viewport orientation once, and account for culling/front-face and scissor mapping.
A negative-height viewport has an explicit origin requirement in the
[Vulkan viewport contract](https://docs.vulkan.org/refpages/latest/refpages/source/VkViewport.html).
Original GL clip depth and default Vulkan clip depth also differ. Keeping the
original matrices needs enabled `depthClipControl` with a matching
[`negativeOneToOne` pipeline state](https://docs.vulkan.org/refpages/latest/refpages/source/VkPipelineViewportDepthClipControlCreateInfoEXT.html),
or a separately reviewed derived-projection profile. Neither choice is enabled here.

## Target, resource and lifetime requirements

LEQUAL needs the logical current framebuffer's real depth attachment and defined
depth contents, even when the explicit inherited depth-write value is false.
Disabling depth testing or inventing a newly cleared GUI depth image changes the
original ordering. Color blending similarly needs defined destination RGB and
alpha. The GUI recipe supplies no clear: LOAD or a source-authorized prior clear
must come from the frame/target journal. Vulkan separates depth-test, depth-write
and comparison state in its
[depth/stencil pipeline contract](https://docs.vulkan.org/refpages/latest/refpages/source/VkPipelineDepthStencilStateCreateInfo.html).

Future ASM work must provide the actual logical color/depth target issuer,
format/sample/generation compatibility, vertex/index byte leases, immutable
667 snapshots, UBO upload/descriptors, and completion-based retirement. It must
record through the public lower child/Frame/RecordGuard contract, without private
owner-field access. The existing textured POSITION-only, depth-off standalone
blit renderer cannot fulfill this GUI recipe.

The proposed interface to a future ASM renderer is a Source-tagged symbolic
pipeline key plus an explicit inherited-state snapshot, a public current target
and canonical recording lease, vertex/index leases and the 667 snapshot lease.
There are no new callable exports, struct offsets or game callback capability
bits in this Source-only stage. Missing or stale state is rejected; target and
coordinate admission remains blocked independently of successful reference checks.

## Pure API and CLI

```python
project(raw_classes, shader_model, uniform_adapter_model, *, profile=PROFILE,
        resource_epoch='original-pack', transform_chain=())
resolve_reference(model, explicit_inherited_state)
scissor_reference(model, [left, bottom, width, height], framebuffer_height, gui_scale)
```

`project` takes explicit bytes/dictionaries, does not mutate inputs or perform
I/O, and verifies the original finite Class bundle and maintained upstream Source
models. This first profile rejects transformed Classes or replacement resources;
an otherwise identical resource/reload epoch still changes the model cache key.
The logical resolver rejects missing/extra state, wrong types, stale epoch,
unsupported equations, zero generations and fake ready model changes. These
checks do not authenticate arbitrary caller-rehashed Source proofs or journals;
the Source verification and exact direct inputs remain required authority.

From the repository root, use explicit original inputs and fresh ignored outputs:

```text
D:/Dev/Python312/python.exe -B -I scripts/vulkan-gui-pipeline-source.py --client-jar <locked-client-JAR> --shader-model <664-source-model.json> --uniform-adapter-model <676-model.json> --output .boom/gui-pipeline/source
D:/Dev/Python312/python.exe -B -I tests/vulkan_gui_pipeline_source.py --client-jar <locked-client-JAR> --shader-model <664-source-model.json> --uniform-adapter-model <676-model.json> --receipt .boom/gui-pipeline/tests.json
```

Fourteen finite Source test groups pass with forty-three rejection cases. They
use the locked original Classes and explicitly controlled logical state, covering
forced blend/depth effects, no-op default branches, mask/depth/cull inheritance,
missing state, Source mutations, false readiness, epochs, original quad indices,
scissor arithmetic/order and nonmutation. Source D adds exact constructor and
Composite Runnable linkage; the retained C failure was an overly narrow Source
helper that expected all nested method references to be static. The real nested
state-method handles are REF5 and are now checked explicitly. No runtime issue or
Native execution was involved.

All actual-client-domain, AOT callback, pipeline-created, Java-adapter and
full-game flags remain false. Passing this Source tool does not prove a rendered
GUI frame, automatic launcher integration or complete Minecraft startup.

## Formal-path validation

Root replayed the published script against the locked original client archive
and upstream models. All 116497 model bytes equal Source D. The published test
path passes the same fourteen groups and forty-three rejection cases. No
assembler, shader compiler, native component, GPU or game process ran during
this publication.

| Ignored artifact | SHA256 |
| --- | --- |
| `.boom/vulkan-gui-pipeline-source-v684-a/formal-source-a/model.json` | `f25abcad5d8a052051c50d5c0925f0e8b1b9a415c650c3adce0f3ef440b46240` |
| `.boom/vulkan-gui-pipeline-source-v684-a/formal-source-a/verification.json` | `80c8e2f5e92bc9228502a18e8552fb0a43462962a8b22a6fa0aababee29c0ad8` |
| `.boom/vulkan-gui-pipeline-source-v684-a/formal-tests-a.json` | `0eb8d79a6d2061d6dd01489977c85ce1758b845ca14d5be74075c800ddf57a8c` |
