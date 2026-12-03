# Vulkan shader preparation inside normal startup

The player `play` path now prepares the seven original Minecraft Java 1.21.1
UI shader programs automatically. A valid client input lock and installed
Python/glslang build tools are required. There is no additional player action
or launcher button. `play --dry-run` reports requirements without compiling.

This is one implemented startup stage. It does not start Minecraft: the
original Java render adapters, linked client game graph, and other runtime
capabilities remain incomplete. The full-game gate stays closed after shader
preparation. No account, desktop automation, JVM or renderer is used here.

## Inputs and generated modules

`src/graphics_startup.rs` resolves the project independently of the process
working directory. It reads only the project's client input lock and optional
`.boom/toolchain.json` entries `python` and `glslang_validator`. These entries
take precedence over the existing installed tools at
`D:/Dev/Python312/python.exe` and
`D:/Dev/VulkanTools/glslang-16.6.0/bin/glslang.exe`. Missing tools are reported;
the launch stage does not install or download them.

`scripts/vulkan-startup-cache.py` reuses the existing source projection,
compiler and full SPIR-V interface reader. The new
`native-config/client-vulkan-source-domain.json` retains the exact client
source namespace already admitted by that projection. It contains identities
and capacities, with no copied game bytes, field-address assumptions or
running-client admission. Original Classes, Code, shader JSON, GLSL and
includes are reparsed from the locked official client JAR on every preparation.

On a cache miss, all fourteen vertex/fragment stages are compiled twice with
the existing Vulkan 1.2 options and glslang's integrated SPIRV-Tools validation.
The complete actual and canonical modules must agree. Reflection then checks
their original vertex inputs, varyings, descriptor bindings, uniform layout
and structural contract. The existing build manifest schema and historical
scope flags are preserved; a separate startup receipt records the new caller.

These seven base programs preserve their original shader math. The separately
verified GUI coordinate profile is not silently applied to every program.
The startup receipt explicitly keeps coordinate-pipeline admission false.

## Cache publication and reuse

The complete key covers the original source/resource key, current input lock,
client source domain, compiler identity and path, build/reflection/parser
tools, startup-cache implementation, and Vulkan target/options. Resource epoch
changes and changed direct inputs produce a different key. Arbitrary resource
packs and nonidentity class transformations are outside this finite profile.

Each key owns an OS file lock. Concurrent preparations wait for its owner and
then verify the published generation. A timeout preserves a live owner's lock.
The same zero-byte lock file is retained, avoiding both nonce writes when a
disk is full and removal that could split waiters across different file
objects. OS ownership ends even after forced process termination. The Windows
byte-lock contract permits a region beyond EOF; see
[Microsoft's locking contract](https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/locking?view=msvc-170).
A compiler failure leaves its diagnostic generation, releases current lock
ownership, and publishes neither an index nor a successful startup receipt.
The small index is replaced atomically after verification.

Every hit reparses the original inputs and checks the complete source model,
fourteen unique stages, all referenced input and module digests, paired SPIR-V
bytes, and full reflected interfaces. A damaged entry is retained and a fresh
generation is compiled; incomplete output is never treated as a hit. The
immutable generation owns both actual and canonical module files.

Directory names use a 128-bit prefix of the key and short unique generation
names to fit native Windows tool path limits. The full 256-bit key remains
mandatory in the index, validation and receipt. Sharing a prefix cannot
authorize a different complete key. Overlong native compiler paths are rejected
before a compile invocation.

Rust checks that the tool's single JSON output matches its saved receipt,
verifies the referenced manifest digest, and retains separate preparation and
game-readiness states. Shader success cannot enable a Java draw, GPU execution
or a completed game. Startup never creates or changes the requested game
directory during these checks.

## Verification

The cache lifecycle test uses the locked original client and installed shader
compiler. Eight groups pass, including 84 real compiler invocations across
first creation, corruption recovery and two concurrent preparations. Ordinary
hits invoke no builder. Nine rehashed manifest mutations are rejected beyond
simple missing-file or stale-digest checks. Controlled compiler failure,
disk-full lock creation, OS-lock acquisition failure and foreign-lock timeout
publish no partial success. A separate test process holds a real lock, is
forcibly terminated, and leaves the complete cache immediately reusable with
zero compiler calls. Original inputs stay intact.

The generated test receipt is
`.boom/vulkan-startup-cache-v713-a/test-d/verification.json`, SHA256
`749cdc6c82a9f4e7a52702144ec76fe48abd5329827cf787810bfb5af8bfa7f6`.
It records build-tool tests only; the parallel preparation test is not a
measurement of game multicore performance.

Nine Rust contract tests also pass. Actual `boom play` was run twice from a
different working directory, with no account session: the first request built
the fourteen module pairs in 28 compiler calls, and the second verified the
same manifest and made zero compiler calls. `play --dry-run` prepared nothing.
Both real requests then stopped at the still-closed full-game gate; the
requested game directory was never created. The separate actual-entry receipt
is `.boom/vulkan-startup-cache-v713-a/play-a/verification.json`, SHA256
`690fd6a81f0a46c7ae5010b91c0d66c0ddc7f6a4faf8926adbdd0082fcad1c97`.

The existing source/interface regression suite separately passed thirteen
groups and 126 real-module mutation rejections against a new cache generation.
Its receipt is `.boom/vulkan-startup-cache-v713-a/original-source-regression-a.json`,
SHA256 `a322a0f3a6f5e36b577da27eb97178a482e9b60deea86851e9d3a525025e37e9`.

Previous Vulkan GPU draw/present and finite coordinate results keep their
original component scopes. This startup work does not add graphics objects to
the current 389-object original-entry image or claim a Minecraft window/world.
