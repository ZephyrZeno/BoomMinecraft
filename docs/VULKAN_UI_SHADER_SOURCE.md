# Original seven UI shader source conversion

This new build-tool module converts all seven remaining original Java1.21.1 UI
shader programs into explicit Vulkan GLSL interfaces. It reads the locked
original client archive, program JSON, both shader stages, imported GLSL and
the actual original Java Class/Code used to preload formats and supply values.
It preserves every main/helper function token and produces complete inverse
records for expanded source. Existing641 `blit_screen`,650 source admission and
661 ASM component files are unchanged.

Source interface closure and shader compilation do not implement the original
Java calls, runtime uniform updates, texture/resource selection, pipeline state
or a complete GUI frame. All emitted runtime-admission and game-success flags
remain false. There is no OpenGL/WGL execution or fallback in this tool.

## The seven complete source profiles

| Program | Original vertex attributes and byte offsets | Stride | std140 bytes | Original sampled resources |
| --- | --- | --- | --- | --- |
| `rendertype_gui` | Position0, Color12 | 16 | 144 | none |
| `rendertype_gui_overlay` | Position0, Color12 | 16 | 144 | none |
| `position` | Position0 | 12 | 192 | none |
| `position_color` | Position0, Color12 | 16 | 144 | none |
| `position_tex` | Position0, UV0 at12 | 20 | 144 | Sampler0 in fragment |
| `position_tex_color` | Position0, UV0 at12, Color20 | 24 | 144 | Sampler0 in fragment |
| `rendertype_text` | Position0, Color12, UV0 at16, UV2 at24 | 28 | 192 | Sampler0 in fragment, Sampler2 in vertex |

The real Java preload calls in `ges.a(Lauh;)V`, declared slot13, supply the
selected `fbg` fields. The new parser reads their original String/CP/invocation
and publication PCs, derives formats from `fbg.<clinit>`, numeric element types
from `fbo$a`, registrations from `fbo`, and the original usage lambda handles
and methods from `fbo$b`. `fbn$a` builder methods are retained as Code provenance.

Position is float3 (`VK_FORMAT_R32G32B32_SFLOAT`), UV0 is float2
(`VK_FORMAT_R32G32_SFLOAT`), Color is normalized unsigned byte4
(`VK_FORMAT_R8G8B8A8_UNORM`) and UV2 is signed short2
(`VK_FORMAT_R16G16_SINT`) delivered to the original `ivec2` input. Source
normalization is verified against the actual COLOR pointer callback's true
argument; the UV usage retains its integer pointer branch. Explicit vertex
locations follow the original format order. Original interstage names/types
agree completely and get corresponding explicit locations in both stages.

`position` and `rendertype_text` import the actual `fog.glsl`. The conversion
retains `linear_fog`, `linear_fog_fade` and `fog_distance`, including unused
helpers, as complete original function token streams. Original spherical and
cylindrical distance branches are kept. The other five programs contain only
their original main functions; no replacement lighting/fog algorithm is added.

Text retains the exact signed integer `UV2 / 16` and vertex `texelFetch` into
Sampler2. Its fragment atlas lookup, color multiplication and alpha threshold
stay unchanged. The original zero-alpha discard in the gui/color profiles and
the0.1 threshold in textured-color/text profiles are distinct and preserved.
The tool never substitutes a generic demo shader for these bodies.

## Explicit interfaces without expression edits

Only original `#version150` and interface declarations are adapted. Version450,
location qualifiers, descriptor set/binding qualifiers and one anonymous
uniform block are emitted. Anonymous members retain the exact original global
uniform names, so all function expressions and matrix multiplication order
remain token-identical. The original source is not rewritten to reference a
new algorithm or a replacement uniform object name.

Set0/binding0 is one shared `BoomUIUniforms` block with explicit std140 offsets
and column-major matrix layout. The block contains every original program JSON
uniform in its original JSON order, including fields unused in one stage; both
stages therefore have the same complete block contract.

| Uniform | Offset | Representation |
| --- | --- | --- |
| ModelViewMat | 0 | mat4,64 bytes, MatrixStride16, column-major |
| ProjMat | 64 | mat4,64 bytes, MatrixStride16, column-major |
| ColorModulator | 128 | vec4,16 bytes |
| FogStart, for position/text | 144 | float32 |
| FogEnd, for position/text | 148 | float32 |
| FogColor, for position/text | 160 | vec4,16 bytes |
| FogShape, for position/text | 176 | signed int32 |

The basic block occupies144 bytes; the fog block rounds to192 bytes. Defaults
come from the exact original JSON and the build-time packer initializes all
padding. A supplied snapshot must contain every field, exact component counts
and valid finite32 values; missing entries never silently reuse defaults. The
packer copies mat4 component order unchanged and performs no transpose. The
model records actual `faz` Matrix4f.get(FloatBuffer)/upload Code provenance.
This Python packer is a build/reference utility, not a delivered game runtime
uniform writer.

Combined image samplers occupy set1, with bindings assigned by original JSON
ordinal. Text's Sampler0 is binding0 and Sampler2 is binding1. That physical
binding is not a claim that the Java logical texture slot changed to1. Original
names are retained; the future runtime must resolve the source-bound named
sampler value and its actual generation/pin/content/layout policy.

The actual `gfn` constructor associates uniform names with fields. Its declared
slot18 supplies per-draw ModelViewMat and ProjMat from parameters/local2/local3,
ColorModulator from `RenderSystem.getShaderColor`, and fog values from the
original fog getters and FogShape integer method. The emitted model records
the exact field-read, getter and setter PCs. JSON default bytes do not replace
those dynamic original values.

## Coordinate and pipeline admission stays separate

No synthetic shader Y flip or Z remap is emitted. Original matrix expressions,
vertex coordinates, fog calculations and texture coordinates are unchanged.
Changing the shader version/descriptor declarations does not itself reconcile
OpenGL's clip-depth convention with Vulkan's default convention. A future
runtime needs independently source-bound projection, viewport/row and clip-depth
admission. Merely compiling these shaders cannot authorize a blind global flip
or depth adjustment.

Original gui and gui-overlay GLSL are identical; their Java pipeline state can
still differ. The tool does not invent a shared blend, depth, write-mask,
scissor, topology or destination LOAD profile. Each program reports concrete
remaining runtime blockers: an ASM per-draw immutable std140 writer, original
texture/sampler issuers, source-bound pipeline-state coordination, coordinate
admission and original Java/frame integration. The existing661 blit-only
pipeline is not enabled for these new descriptor/vertex contracts.

## Source authority, invalidation and rejection

The client JAR is SHA-256
`499f6897d1837516680f3114072d8106e11c9adcd933fe5cf051b551089b0c99`.
The source API pins22 original resources (seven JSON,14 shader stages and one
include),11 Class identities and the complete650 client namespace projection.
It reparses41 selected original Code bodies and records archive entry, Class
and Code digests and invocation PCs. It does not read batch ASM/COFF/runtime
metadata or substitute server numeric IDs. New Class names have source identity
only; no new numeric runtime entry is manufactured.

The original include preprocessor is represented by the actual `fap` and
`gfn$1` Class/Code provenance. The closed parser handles the actual150 directives
and imports, expands each include once, records parent/line/entry edges, and
rejects cycles, traversal, missing files and unsupported directives/macros.
The finite original resource hashes must still match; implementing this include
resolver does not claim general resource-pack or GLSL-preprocessor support.

The pure `project(resources, raw_classes, source_context, *, resource_epoch,
transform_chain)` API takes explicit byte dictionaries. It does not mutate them
or execute a compiler. The cache identity includes the original namespace,
Class/Code/interface/resource identities, ordered transformer id/version and
resource-pack priority/reload epoch. Identity transforms must bind the actual
whole Class bundle and have identical input/output hashes. Changed transformed
Class bytes or replacement resources require a newly validated profile and are
rejected here. Even unchanged bytes get a different key after a reload epoch or
transformer version/order change.

The source verification artifact also pins the live Source API/parser and all
direct files. The build tool validates these artifacts and replays the complete
model from the locked archive before compiling. A caller cannot rehash an edited
generated GLSL/interface model to bypass source checks. Cache reuse must validate
the complete direct-input proof, not trust a cache-key string alone. The separate
build key includes compiler/validator hashes, builder/reflection API identities,
target environment and compile options. Resource/device/draw lifetime admission
is not a shader cache fact.

## One-command build workflow and finite checks

All outputs must be fresh project-ignored `.boom`, `target` or `dist` paths.
Original resources, expanded sources and SPIR-V stay there. Only the new tools,
tests and this document are formal files; old641/650 scripts are not edited.

Source-only projection:

```powershell
python scripts/vulkan-ui-shader-source.py --client-lock .boom/locks/client.json --source-subset .boom/vulkan-client-call-source-v650-a/original-source-subset.json --output .boom/ui-shaders/source
python tests/vulkan_ui_shader_source.py --source-verification .boom/ui-shaders/source/verification.json --receipt .boom/ui-shaders/source-tests.json
```

Prepare a complete28-call compiler plan without executing a tool:

```powershell
python scripts/vulkan-ui-shader-build.py --source-verification .boom/ui-shaders/source/verification.json --compiler D:/Dev/VulkanTools/glslang-16.6.0/bin/glslang.exe --prepare-only --output .boom/ui-shaders/plan
```

The same build CLI can automatically project original sources and compile in
one invocation; no player translation/compile buttons are added:

```powershell
python scripts/vulkan-ui-shader-build.py --client-lock .boom/locks/client.json --source-subset .boom/vulkan-client-call-source-v650-a/original-source-subset.json --compiler D:/Dev/VulkanTools/glslang-16.6.0/bin/glslang.exe --output .boom/ui-shaders/build
```

Root owns actual compiler/validator execution for the initial publication. Each
of14 actual stages and14 canonical stages uses real glslang, Vulkan1.2 and its
integrated `--spirv-val` SPIRV-Tools validation. An explicit `--validator` adds
an independent installed spirv-val call for each module; absence remains recorded
as independent validation false. Every stage pair must match complete SPIR-V
bytes and reflected interface. Tool timeout/errors preserve logs and first
failure artifacts; the build does not run native code or create a GPU pipeline.

The finite reflection checks the complete main entry/global interface, plain
float/signed integer vertex and varying types/locations, all sampler set/bindings,
the entire shared UBO, member names/types/offsets, ColMajor/MatrixStride and the
original vertex builtin block. It rejects additional resource/storage profiles.
Reflection is not a general SPIR-V validator or arithmetic/GPU proof.

The12 initial Source groups cover every original resource/Class mutation,
client/server namespace substitution, includes, full source inverses, actual
generated function token equality, physical vertex formats, text integer
sampling, uniform layout/defaults/padding, malformed snapshots, cache epochs,
transform order/version and rehashed generated-model/source attacks. An optional
`--build-manifest` test replays all14 Root-compiled real modules and mutates their
locations, descriptors, offsets, matrix stride/order, scalar width, header and
truncation to exercise the reflection boundary. These tests do not manufacture
synthetic shader success or run GPU code.

## Primary technical contracts

The new block follows extended/std140 alignment described by the Khronos
[Vulkan shader memory layout guide](https://docs.vulkan.org/guide/latest/shader_memory_layout.html).
Explicit locations, uniform blocks, offsets and column-major matrix layout
follow the Khronos
[GLSL4.50 specification](https://registry.khronos.org/OpenGL/specs/gl/GLSLangSpec.4.50.pdf).
The unresolved clipping/viewport boundary is defined by Vulkan
[fixed-function vertex post-processing](https://docs.vulkan.org/spec/latest/chapters/vertexpostproc.html).

No shader conversion or compile receipt establishes original Java execution,
sampler/resource ownership, pipeline/depth/viewport equivalence, a visible GUI,
Minecraft client/world startup or game performance. Those scopes remain
explicitly unverified until their actual ASM integrations and tests exist.

## Completed build and publication validation

Root compiled all14 stages in actual/canonical pairs:28 successful glslang
invocations with integrated SPIRV-Tools validation. Every pair is byte-identical.
Both paths compile the same source projection, so this establishes repeat-build
determinism rather than an independent arithmetic-equivalence proof.

The completed13-group test run includes the original12 source groups and126
mutated real-module cases. Each module tests the first matching field in seven
interface categories plus header and truncation,14 times9. It does not mutate
every member field or establish GPU arithmetic. The initial test-only mismatch
between a fresh tuple and its JSON-persisted list was corrected by explicit
JSON normalization before the same complete reflection comparison. Compiler,
source/interface tools and compiled modules were unchanged.

Independent review reopened the original JAR and Classes, re-derived source
expansion/function tokens and decoded the real modules separately. It verified
the full retained interfaces and logged compile commands without invoking a
compiler or GPU. No separate external spirv-val or extra canary was run.

Formal-path source replay produces the identical339903-byte model and all14
identical GLSL files. The published source/interface/build tools and final test
match the verified candidate bytes. The formal13-group test reuses those same
compiled modules; publication adds no redundant compiler invocation.

| Ignored project artifact | SHA-256 |
| --- | --- |
| `vulkan-ui-shader-source-v664-a/build-a/manifest.json` | `6a0ad24e27a798c35f8ff7e469521606d8b0afda774f4fe73e656ed0cca2313c` |
| `vulkan-ui-shader-source-v664-a/source-SPIRV-tests-b.json` | `a0172f92d74a28a17e145ead0881aff00d35784d199369bca8987bc2b4faea83` |
| `vulkan-ui-shader-source-v664-a/formal-source-SPIRV-tests-a.json` | `691244be0683e228d47ce4d65c07f697963e457269a229d9d8a0a12d4a85da7d` |
| `vulkan-ui-shader-source-v664-a/formal-equivalence-a.json` | `2f6fbb4dd74ad08d84407bae13b50543bed3e982e3e6dc6cc43cee4f992ac4b5` |
| `vulkan-ui-shader-review-v664-a/receipt.json` | `d2e6f17306179647833007d7b32b897eaeb124e189ba465a86d109710d6ac9e3` |

Original resources and generated GLSL/SPIR-V remain in ignored storage. These
results add no draw provider, runtime uniform writer, Java adapter, framebuffer
pixels or Minecraft startup evidence.
