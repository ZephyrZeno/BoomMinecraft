# BoomMinecraft

[简体中文（默认）](README.md) | **English**

An experimental project for **Minecraft: Java Edition 1.21.1 on Windows x64** with the [BoomAOT compiler](docs/AUTOMATIC_TRANSLATION.md), an assembly runtime, and a launcher.

BoomAOT compiles Java bytecode ahead of time into x86-64 assembly. The goal is to automate translation, runtime adaptation, and linking at launch, with game logic, runtime services, Vulkan rendering, and in-game optimizations written entirely in assembly.

> **In development. The project cannot yet fully launch vanilla Minecraft or enter a world.**

## Current status

| Area | Status |
| --- | --- |
| Vanilla client | The [account-free diagnostic](docs/DEVELOPMENT.md#原版客户端入口) reaches client `Main.main` and stops at a reflective method lookup while processing launch arguments, before the main menu |
| Vanilla server | An account-free test reached server `Main`. Startup and world creation remain incomplete |
| Assembly Vulkan rendering and in-game performance optimizations | In development, with full validation pending |
| Mod compatibility | Fabric, NeoForge, and other loaders are planned after full vanilla support |

[Batch translation and runtime adaptation](docs/AUTOMATIC_TRANSLATION.md) · [Native startup results](docs/MBEAN_CONSTRUCTOR_LAUNCH.md)

## Documentation (Chinese)

- [Development environment, commands, and layout](docs/DEVELOPMENT.md)
- [Design and milestones](docs/DESIGN.md)
- [Automatic translation and launch flow](docs/AUTOMATIC_TRANSLATION.md)
- [Offline build context views](docs/ASSEMBLY_BUILD_VIEWS.md)
- [Vulkan renderer design](docs/VULKAN_RENDERER.md)
- [Implementation and validation records](docs/IMPLEMENTATION.md)
- [Historical progress and development commands](docs/README_HISTORY.md)
