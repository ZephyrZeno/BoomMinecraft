# BoomMinecraft

[简体中文（默认）](README.md) | **English**

An experimental project for **Minecraft: Java Edition 1.21.1 on Windows x64** with the [BoomAOT compiler](docs/AUTOMATIC_TRANSLATION.md), an assembly runtime, and a launcher.

BoomAOT compiles Java bytecode ahead of time into x86-64 assembly. The goal is to automate translation, runtime adaptation, and linking at launch, with game logic, runtime services, Vulkan rendering, and in-game optimizations written entirely in assembly.

> **In development. The project cannot yet fully launch vanilla Minecraft or enter a world.**

## Current status

| Area | Status |
| --- | --- |
| Compiler and assembly runtime | Parts of the original game code have executed; startup dependencies are still being implemented |
| Complete vanilla startup and world creation | Incomplete |
| Assembly Vulkan rendering and in-game performance optimizations | In development; full validation is incomplete |
| Mod compatibility | Fabric, NeoForge, and other loaders are planned after full vanilla support |

[Batch translation](docs/AUTOMATIC_TRANSLATION.md) covers every vanilla server method with bytecode. The [latest account-free run](docs/MBEAN_CONSTRUCTOR_LAUNCH.md) stopped while creating the cave vines light emission callback.

## Documentation (Chinese)

- [Development environment, commands, and layout](docs/DEVELOPMENT.md)
- [Design and milestones](docs/DESIGN.md)
- [Automatic translation and launch flow](docs/AUTOMATIC_TRANSLATION.md)
- [Offline build context views](docs/ASSEMBLY_BUILD_VIEWS.md)
- [Vulkan renderer design](docs/VULKAN_RENDERER.md)
- [Implementation and validation records](docs/IMPLEMENTATION.md)
- [Historical progress and development commands](docs/README_HISTORY.md)
