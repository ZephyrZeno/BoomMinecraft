# BoomMinecraft

[简体中文（默认）](README.md) | **English**

An experimental Java bytecode-to-assembly compiler, assembly runtime, and launcher for **Minecraft: Java Edition 1.21.1 on Windows x64**.

The goal is to run complete vanilla Minecraft through an in-house x86-64 assembly backend and a Vulkan renderer written in assembly, with all game logic, runtime services, and in-game optimizations also written in assembly. The launcher prepares, translates, and compiles automatically during launch. Mod compatibility follows completion of vanilla support.

> **In development. The project cannot yet fully launch vanilla Minecraft or enter a world.**

## Current status

| Area | Status |
| --- | --- |
| Compiler and assembly runtime | Parts of the original game code have executed; startup dependencies are still being implemented |
| Complete vanilla startup and world creation | Incomplete |
| Assembly Vulkan rendering and in-game performance optimizations | In development; full validation is incomplete |
| Mod compatibility | A later phase; boundaries are being designed |

See [int-return hidden-class assembly translation](docs/INT_REFERENCE_LAMBDAFORM.md) for the latest progress. The translated hidden class is now integrated into the full image and has been defined and initialized by the original entry; further startup dependencies remain. Complete game startup, worlds, and game performance are still unverified.

## Documentation (Chinese)

- [Development environment, commands, and layout](docs/DEVELOPMENT.md)
- [Design and milestones](docs/DESIGN.md)
- [Automatic translation and launch flow](docs/AUTOMATIC_TRANSLATION.md)
- [Vulkan renderer design](docs/VULKAN_RENDERER.md)
- [Implementation and validation records](docs/IMPLEMENTATION.md)
- [Historical progress and development commands](docs/README_HISTORY.md)
