# BoomMinecraft

**简体中文（默认）** | [English](README.en.md)

面向 **Minecraft Java 版 1.21.1 · Windows x64** 的实验性字节码到汇编编译器、汇编运行时与启动器。

目标是通过自研 x86-64 汇编后端与汇编 Vulkan 运行完整原版，游戏逻辑、运行时及游戏内优化全部使用汇编。启动器在启动时自动完成准备、翻译与编译；完整原版完成后再推进模组兼容。

> **开发中，尚不能完整启动原版游戏或进入世界。**

## 当前状态

| 部分 | 状态 |
| --- | --- |
| 自研编译链与汇编运行时 | 已执行部分真实原版代码，持续补齐启动依赖 |
| 完整原版启动与世界创建 | 尚未完成 |
| 汇编 Vulkan 渲染及游戏内性能优化 | 开发中，尚未完成整体验证 |
| 模组兼容 | 后续阶段，边界设计中 |

[最新进展](docs/MBEAN_CONSTRUCTOR_LAUNCH.md) · 原生服务端在 `MappedRegistry.register()` 中已越过 `ObjectArrayList.size()`，停在 `Reference2IntOpenHashMap.put()`，尚未创建世界。

## 文档

- [开发环境、命令与目录](docs/DEVELOPMENT.md)
- [设计与阶段安排](docs/DESIGN.md)
- [自动翻译与启动流程](docs/AUTOMATIC_TRANSLATION.md)
- [离线构建上下文视图](docs/ASSEMBLY_BUILD_VIEWS.md)
- [Vulkan 渲染设计](docs/VULKAN_RENDERER.md)
- [实现与验证记录](docs/IMPLEMENTATION.md)
- [历史进度与开发命令](docs/README_HISTORY.md)
