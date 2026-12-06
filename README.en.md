# BoomMinecraft

[简体中文（默认）](README.md) | **English**

An experimental Java bytecode-to-assembly compiler, assembly runtime, and launcher for **Minecraft: Java Edition 1.21.1 on Windows x64**.

> **In development. The project cannot yet fully launch vanilla Minecraft or enter a world.**

## Project goals

- Use an in-house Java bytecode-to-x86-64-assembly backend.
- Implement game logic, the runtime, and in-game multicore, GPU, and memory optimizations in assembly. The translator, build tools, and launcher may use other languages.
- Use a custom Vulkan backend written in assembly, with shader translation and compilation included in the launch process.
- Keep the player-facing launcher focused on starting the game. Prepare inputs, translate, and compile automatically during launch.
- Complete vanilla before adding mod compatibility. Plan for class loading, transformations, and invalidating cached optimizations from the start.

## Current status

| Area | Status |
| --- | --- |
| Compiler and assembly runtime | Parts of the original game code have executed; startup dependencies are still being implemented |
| Complete vanilla startup and world creation | Incomplete |
| Assembly Vulkan rendering and in-game performance optimizations | In development; full validation is incomplete |
| Mod compatibility | A later phase; boundaries are being designed |

See the [latest original-entry verification record](docs/PRIVATE_INSTANCE_HANDLE_DISPATCH.md) for the verified scope and remaining work. Subset tests, development probes, and JDK comparisons do not establish complete game startup.

## Documentation (Chinese)

- [Development environment, commands, and layout](docs/DEVELOPMENT.md)
- [Design and milestones](docs/DESIGN.md)
- [Automatic translation and launch flow](docs/AUTOMATIC_TRANSLATION.md)
- [Vulkan renderer design](docs/VULKAN_RENDERER.md)
- [Implementation and validation records](docs/IMPLEMENTATION.md)
- [Historical progress and development commands](docs/README_HISTORY.md)
