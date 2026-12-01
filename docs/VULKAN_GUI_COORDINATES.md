# Finite GUI clip-depth and viewport adapter

The original GUI vertex shader produces OpenGL clip coordinates. The existing
native GUI test renderer accepts Vulkan's native clip volume. This component
adds a distinct, explicit coordinate profile so that controlled negative
original clip depths remain visible and image rows have the intended direction.
All renderer and resource-lifetime code executes as x64 assembly. Shader
conversion and SPIR-V compilation are build operations.

The build tool preserves the original GUI vertex operations and appends
`gl_Position.z = (gl_Position.z + gl_Position.w) * 0.5;` after them. This is the
conversion described in the [Khronos depth guide](https://docs.vulkan.org/guide/latest/depth.html).
The fragment SPIR-V is reused unchanged. The new vertex stage is compiled twice;
the complete actual and canonical modules are identical, glslang's integrated
SPIRV-Tools validation passes, and the existing complete interface reader checks
the original vertex inputs, varying and 144-byte uniform block.

The assembly sets viewport `(0,H,W,-H,0,1)`, uses the whole target as scissor,
and keeps culling disabled. Negative viewport height and its corresponding
origin follow the [Vulkan viewport contract](https://docs.vulkan.org/refpages/latest/refpages/source/VkViewport.html).
No depth-clip extension, extra matrix edit or shader Y inversion is used.

## Native contract and preserved behavior

The new public names use `boom_vulkan_gui_coordinates_` with the existing `_v1`
suffix. Their record sizes and operation arguments match the earlier finite
GUI owner. The immutable pool is `boom_vulkan_gui_coordinates_pool_v1`.
NativeConfig128 must contain coordinate profile **2** at DWORD60; profile1 is
rejected before resources are opened. The original native-only GUI owner keeps
its separate exports and profile1 behavior.

The producer first replays the complete admitted G renderer from the formal
template and its locked assets. A complete inverse proves that the new source
changes only the shader pool, public prefix, coordinate-profile check and
viewport instructions. Geometry, descriptors, depth/blend state, frame/guard
identity, pending-stage handling, exact abort authority, immutable uniform
leases and retry-safe resource retirement remain the admitted G code.

This remains a finite offscreen renderer. It uses a whole-target viewport and
scissor, disabled culling, controlled clipW=1 and small explicit matrix values.
The depth mapping describes this bounded coordinate policy. It does not prove
all finite FP32 inputs equivalent: the added sum can overflow or round at
extreme values. Perspective, partial viewport/scissor mapping, front-face
adaptation and actual Java projection/state admission require separate work.
The public uniform view does not authenticate arbitrary matrix contents.

## Actual GPU results

Root built one actual/canonical assembly pair and linked one DLL, reusing the
four existing lower/window/uniform objects. Independent review checked the
complete new COFF pair and its actual DLL bytes, named relocations, permissions,
BSS, 23 unwind entries and the required retained-object targets. This is one
actual DLL; no independent second PE build is claimed.

Three real GPU scenes each recorded three indexed draws into a 4x4 RGBA image:

| Original clip Z for the three draws | Verified behavior |
| --- | --- |
| -0.6, -0.2, -0.8 | Negative original depth remains visible; the later deeper draw fails LEQUAL; the nearer quarter appears at the top right. |
| -1.25, 0.25, 1.25 | Near and far clipping reject the first and third draws; the middle draw covers the target. |
| -1.25, 1.25, -0.8 | Both full quads are clipped; only the top-right quarter changes the initial color. |

All **192 RGBA bytes** exactly matched the independent original clip-volume,
depth and blend reference; maximum difference was **0**, with tolerance1.
The three cases used real shader fetch, immutable buffers/descriptors, GPU
submission, completed image readback and successful resource cleanup. Ready
snapshots stayed unchanged, and profile1 rejection was exercised in every case.

| Ignored receipt | SHA256 |
| --- | --- |
| `.boom/vulkan-gui-coordinate-v707-a/source-a/verification.json` | `b7c060ab888701396f20b3fb6a5ebf6e6d7bfd411d8640390c71eefb4356262b` |
| `.boom/vulkan-gui-coordinate-v707-a/machine-a/verification.json` | `668897c4af2ba656731defe5c8564474c01062095b60d887607a9e6682d57a59` |
| `.boom/vulkan-gui-coordinate-review-v707-a/review-a.json` | `9e1b296b5fc296764cc1ec56821d12c898b0e482d9500cac9dafa1ba06c4171f` |
| `.boom/vulkan-gui-coordinate-v707-a/native-a/verification.json` | `d1c4bf32865422bb19cacd282483f011c30c519dcc50682f20b7e045df21e4b8` |

The pixels belong to the owned offscreen image. They do not establish a
presented Minecraft GUI, an original Java draw, general coordinate equivalence,
client-window integration or full game startup. The current original-entry
game image has not acquired this graphics component.

## Build tooling

`scripts/vulkan-gui-coordinate-source.py` replays the original inputs and emits
a shader plan by default. `--execute-root-shaders` performs the two new vertex
compilations and emits the complete assembly pair; it reuses the fragment.
`scripts/vulkan-gui-coordinate-build.py` plans two ML invocations and one LINK;
only `--execute-root` executes them. `tests/vulkan_gui_coordinates_native.py`
requires an exact independent machine/PE review and `--execute-root-native`.
These are developer commands, not player-facing launcher buttons. Final
startup integration still needs the real original render journal, Java value
capture, resource generations and the single later Window.flip boundary.
