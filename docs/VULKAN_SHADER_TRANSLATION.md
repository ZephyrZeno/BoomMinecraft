# Original shader source and Vulkan build manifest

`scripts/vulkan-shader-source.py` is a build tool for the original Java 1.21.1 client resources. Its first profile is the real `blit_screen` program used by `RenderTarget._blitToScreen`; it is not a replacement triangle shader. The original client jar, GLSL and generated SPIR-V remain in ignored build directories. The delivery game runtime remains assembly.

The current result is a pair of compiled shader modules and source evidence. No Vulkan graphics pipeline, original Java draw, rendered-frame present, GLCapabilities adapter or automatic launcher integration is implemented by this tool.

## Original draw contract

The caller supplies the locked jar digest and original Class names/method slot. The tool reads those Classfiles directly with the existing formal Classfile parser. It derives the four source `addVertex(FFF)` constants, the selected vertex format's original element/type enum, the real QUADS enum field and the actual `RenderSystem.sharedSequentialQuad` bootstrap implementation. The latter uses the consumer type in the original lambda descriptor, including the original fastutil consumer; it is not replaced with a guessed Java declaration. This original QUADS mode already uses indexed triangles (GL mode4), rather than a physical GL_QUADS draw.

For the admitted profile the source contract is:

- Four POSITION vertices `(0,0,0)`, `(1,0,0)`, `(1,1,0)`, `(0,1,0)`.
- One `FLOAT` element, three components, byte stride12/offset0. Vulkan location0/binding0 uses `VK_FORMAT_R32G32B32_SFLOAT`.
- Original six indices `0,1,2,2,3,0`, represented by a Vulkan triangle list. The quad diagonal and vertex order are preserved.
- Original sampler `DiffuseSampler`, no uniforms. Vulkan set0/binding0 is a combined image sampler visible to the fragment stage.

The original Java method also controls depth test/write, RGB/alpha write mask, viewport, blend and sampler binding. Those operations remain a required source adapter/state contract. The shader build does not bypass or execute them. In particular the normal blit writes RGB and preserves destination alpha; an eventual pipeline must not silently use RGBA writes.

## Translation and rejection boundary

The first profile accepts the original program JSON and the finite GLSL150 interface/body shape. It emits GLSL450 with explicit matching interface locations and the sampler descriptor binding. Both `main` bodies remain token-identical, including the original position arithmetic and texture operation. Unsupported directives, uniforms, samplers, interface changes, arithmetic/depth changes and duplicate JSON keys are rejected.

The original blit emits clip `z=w=1`, already valid for the Vulkan depth interval. This does not establish a general OpenGL-to-Vulkan depth transformation. Other original programs require an explicit `z'=(z+w)/2` policy or an equally source-reviewed projection conversion. Y/texture-row orientation also belongs to the target/presentation contract: offscreen logical framebuffer rows and the surface viewport must be specified together. A blind global shader/texture Y flip is not provided.

The seven other UI preload programs remain source inventory. A later general frontend must preserve their matrix/uniform updates, packed vertex attributes, integer lightmap coordinates, sampler slots, alpha discard, fog functions and resource-pack/include precedence. Merely converting `#version` is insufficient for them.

## Build and validation

Use explicit paths; no environment changes or automatic downloads occur in this source tool:

```text
python scripts/vulkan-shader-source.py --jar <locked-client.jar> --expected-jar-sha256 <sha256> --draw-class <original-RenderTarget> --draw-slot <original-slot> --format-class <original-DefaultVertexFormat> --element-class <original-VertexFormatElement> --type-class <original-element-Type> --mode-class <original-VertexFormat-Mode> --compiler <pinned-glslang.exe> --output .boom/<fresh-directory>
```

The compiler receives `-V --target-env vulkan1.2 --spirv-val`. Each stage is independently generated twice and its complete SPIR-V bytes must match. The build closes this finite source interface: actual void/no-parameter entry function, entry-interface IDs, globals, float32 locations, the original four-member vertex BuiltIn block and the exact float32/non-depth/non-array/single-sample 2D combined sampler. IDs are followed through their declarations rather than hardcoded. For SPIR-V1.4 and later the entry interface includes source resource globals as well as input/output variables; earlier versions restrict that list to input/output. This follows [OpEntryPoint and type rules](https://registry.khronos.org/SPIR-V/specs/unified1/SPIRV.html).

These bounded source-interface checks are not a general SPIR-V validator. `--spirv-val` exercises the validator integrated in glslang; an optional `--validator <spirv-val.exe>` adds a separately invoked validator. The manifest records these two scopes separately. Unit counterexamples alter bytes to test rejection; they do not claim that the altered modules are valid SPIR-V or have been executed.

Every input receives a before/after digest. The cache identity includes the original resources/Class-derived contract, source API, exact compiler, target environment and translated text. The compiler is a build dependency, not a game DLL. Pipeline/device format limits and the full renderer state must join a future pipeline-cache key; this shader cache alone is not a pipeline cache.

Source guards can consume the ignored original input without adding assets to Git:

```text
python tests/vulkan_shader_source.py --jar <locked-client.jar> --expected-jar-sha256 <sha256> --spirv-manifest .boom/<build>/manifest.json
```

Without the jar arguments the original-resource cases are explicitly skipped. Without the manifest the actual-module interface/byte-counterexample cases are explicitly skipped. Structural boundary tests still run. None of these test modes starts a GPU or Guest.

## Ownership needed before native drawing

The frozen Vulkan635 interface supplies initialization, an owned hidden HWND/device, diagnostic clear/readback, clearing present, pump and close. It exposes no rendering/device lease. Another component must not read/write its private fields or use its clearing present as a rendered-frame submission.

The next assembly ownership API needs an explicit device-child attachment and same-thread frame lease. A renderer child must keep the device alive until all its pipelines, shader modules, descriptors, images, buffers and submissions are finished/destroyed. Frame acquire, command begin, submit, present and completion remain owner-controlled, including per-image present semaphores and maintenance1 present fences. Closing with a live child/lease must fail while retaining ownership; an error must not manufacture a completed frame. Device-lost destruction and every retry retain explicit state.

Original MeshData/ByteBuffer adapters also need a source-bound copy or managed lifetime across GC. Raw managed pointers must not be retained merely because they were passed in native registers. These interfaces, actual Java source adapters and the original rendered-frame path remain unimplemented.

Primary contracts: [Khronos glslang](https://github.com/KhronosGroup/glslang), [Vulkan shader interfaces](https://docs.vulkan.org/spec/latest/chapters/interfaces.html), [vertex post-processing](https://docs.vulkan.org/spec/latest/chapters/vertexpostproc.html), and [vertex-input state](https://docs.vulkan.org/refpages/latest/refpages/source/VkPipelineVertexInputStateCreateInfo.html).
