# BoomMinecraft

[简体中文](README.md) | **English**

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

See the [latest implementation record](docs/STATIC_MODULE_REFERENCE_COHORT.md) for the verified scope and remaining work. Subset tests, development probes, and JDK comparisons do not establish complete game startup.

## Development

Requires Rust 1.88+, Java 21, and MSVC x64 tools. In this project's development environment, new tools go in `D:\Dev`; caches and generated artifacts go in the ignored `.boom`, `target`, and `dist` directories.

```powershell
cargo build --release --locked --bin boom
cargo test --locked --lib
.\target\release\boom.exe --help
```

These commands are development entry points. The launcher cannot yet start the complete game. Game execution does not fall back to a JVM or GraalVM.

## Documentation (Chinese)

- [Design and milestones](docs/DESIGN.md)
- [Automatic translation and launch flow](docs/AUTOMATIC_TRANSLATION.md)
- [Vulkan renderer design](docs/VULKAN_RENDERER.md)
- [Implementation and validation records](docs/IMPLEMENTATION.md)
- [Historical progress and development commands](docs/README_HISTORY.md)

## Repository layout

| Path | Contents |
| --- | --- |
| `src/` | Rust translator and development tools |
| `native/` | Assembly runtime and graphics implementation |
| `launcher/` | Launcher |
| `scripts/`, `tests/` | Builds, source validation, and tests |
| `docs/` | Design, implementation records, and validation scope |
