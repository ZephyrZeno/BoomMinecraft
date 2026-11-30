# Vulkan lower output ownership

`scripts/vulkan-error-output-owner-source.py` is a pure source producer. It renders the frozen frame lower first, repairs only that assembly's base prefix, and preserves the complete sidecar and optional legacy bridge source. The old635,638,644 and renderer source files are inputs and remain unchanged. No Vulkan call, assembler or linker runs during projection.

```python
repair_base(original) -> (repaired_base, inverse)
assembly(original, frame_kernel, *, inherited_renderer,
         legacy_signatures=False) -> (combined_assembly, inverse)
```

`inherited_renderer` is the explicit existing frame source module, including its `assembly`, `project_base` and six `SEAMS`. The producer composes those established seams into its repair inverse, including the color-usage publication between the swapchain result check and count initializer. It rejects unknown output destinations, dispatch signatures, extra calls, temporary collisions, changed frame sizes and weakened sidecar index guards. Artifact hashes from the invoking build must additionally bind the exact input sources; this API is not an arbitrary-ASM validator.

An isolated source render is available through:

```powershell
D:/Dev/Python312/python.exe scripts/vulkan-error-output-owner-source.py --legacy-signatures --output .boom/vulkan-output-source
D:/Dev/Python312/python.exe tests/vulkan_error_output_owner_source.py
```

The default variant is the ABI2 frame lower; `--variant base-v1` provides the original six-signature source variant. Paths can be supplied with `--base-kernel`, `--frame-kernel` and `--frame-source-api`. Outputs must use a fresh project `.boom`, `target` or `dist` directory. The CLI emits assembly, an inverse model and a source-only input verification. It never imports historical generated code from fixed ignored paths.

Ordinary Vulkan runtime errors may leave output parameters with unusable contents. These outputs must not become cleanup authority. Existing objects remain usable after memory-exhaustion errors. [Vulkan return-code rules](https://docs.vulkan.org/spec/latest/chapters/fundamentals.html#fundamentals-errorcodes)

| Source path | Publication after repair |
| --- | --- |
| Instance, surface, device, command pool/buffer, image, two memory allocations, buffer, two ordinary fences, acquire semaphore, swapchain, per-image semaphore/fence:15 call sites | API writes a private stack QWORD; the existing result check precedes the original Owner store. |
| MapMemory / OwnerQ176 | Private output becomes the mapped marker only after success. Failed mapping does not cause UnmapMemory. |
| GetSwapchainImages / OwnerD248,Q1080 | Count and up to16 borrowed images remain private until complete success and count1..16 validation. Images remain owned by the swapchain. |
| Base present Acquire / OwnerD260 | Only SUCCESS/SUBOPTIMAL publishes a DWORD index; Q264 is not overwritten. |

The QWORD temporary uses existing stack bytes80..87 in the admitted functions. Borrowed image results use stackD96 and bytes150016..150143 of the existing262144-byte native workspace. No new Owner fields, heap allocations, persistent roots, callbacks or exports are introduced. The original prequery count16 initializer remains for inherited source compatibility; the Owner is not ready until the complete open succeeds. Partial query results remain a finite rejection, following the existing policy. [Swapchain image query](https://docs.vulkan.org/refpages/latest/refpages/source/vkGetSwapchainImagesKHR.html)

Other VkResult queries already check their results before consuming stack/workspace outputs. Void getters are governed by valid usage and do not provide a runtime error return to simulate. Proc-address queries check NULL before dispatch publication. Queue and physical-device handles retain their borrowed lifetimes. Queue submission, barriers, fence reset/wait, maintenance1 presentation completion, device-lost handling, external synchronization and release order remain unchanged. [Void queue getter](https://docs.vulkan.org/refpages/latest/refpages/source/vkGetDeviceQueue.html), [mapping state](https://docs.vulkan.org/refpages/latest/refpages/source/vkMapMemory.html)

The unchanged frame sidecar also writes BaseD260 during its own Acquire. It is a guarded non-owning DWORD exception: non-success/non-suboptimal results bypass acquired phases and clear the frame token through idle/retire paths. Abort with no token does not consume the index; status reports the sidecar index. Its two explicit reads require a successful acquisition, fence completion and range checks. The additional pointer passed to QueuePresent is reached through `end` with a matching nonzero token and completed begin/submit phases. The source proof records all four references and rejects weakened guards. A later Native test must verify error-index poison followed by status/abort/retry; BaseD260 itself need not be cleared on that unchanged sidecar path. [Acquire results](https://docs.vulkan.org/refpages/latest/refpages/source/vkAcquireNextImageKHR.html)

One new combined base+sidecar object pair is required for deployment. The old combined object cannot also be linked. Existing Win32 and renderer objects can retain their interfaces;638's embedded Owner4096, thread/active checks, callback mask and rooting protocol are unchanged. Physical preservation must account for same-section direct REL32 branches from sidecar wrappers into the enlarged prefix. Decode their old/new function targets and local offsets before comparing remaining instruction bytes, named relocations and unwind; do not mask arbitrary immediates. Complete source inverses do not constitute a machine-code equivalence result.

Native fault injection must follow command-specific contracts. Command-buffer allocation and descriptor-set allocation clear their whole output arrays on failure. Pipeline creation can partially succeed: failed slots are NULL, while valid successful handles still require destruction. Nonzero fabricated failure outputs are inappropriate for those cases. [Command buffers](https://docs.vulkan.org/refpages/latest/refpages/source/vkAllocateCommandBuffers.html), [descriptor sets](https://docs.vulkan.org/refpages/latest/refpages/source/vkAllocateDescriptorSets.html), [pipeline partial success](https://docs.vulkan.org/spec/latest/chapters/pipelines.html#pipelines-multiple)

For ordinary output errors, a controlled fixture can return a permitted error with a nonzero output while skipping the real failed operation. Destroy/Free/Unmap guards must record and reject invalid releases before forwarding to the driver; every rejected release fails the case. Real earlier successful resources must still be released through real Vulkan calls. A failed-map simulation must not first perform a successful real map and hide it. An isolated fixture IAT/resolver hook can preserve production instructions; an instrumented source seam must be labeled separately.

Source tests cover publication gates, inverses, the inherited variant, exceptions and rejection boundaries. They establish no Native/GPU result, original Java adapter, rendered Minecraft frame or complete game startup. Those require separate machine, component and original-program evidence.
