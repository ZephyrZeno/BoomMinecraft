# BoomMinecraft

**简体中文（默认）** | [English](README.en.md)

面向 **Minecraft Java 版 1.21.1 · Windows x64** 的实验性项目，包含 [BoomAOT 自动翻译器](docs/AUTOMATIC_TRANSLATION.md)、汇编运行时与启动器。

BoomAOT 将 Java 字节码提前编译为 x86-64 汇编。目标是在启动时自动完成翻译、运行时适配和链接，游戏逻辑、运行时、Vulkan 渲染及游戏内优化全部使用汇编。

> **开发中，尚不能完整启动原版游戏或进入世界。**

## 当前状态

| 部分 | 状态 |
| --- | --- |
| 自研编译链与汇编运行时 | 已执行部分真实原版代码，持续补齐启动依赖 |
| 完整原版启动与世界创建 | 尚未完成 |
| 汇编 Vulkan 渲染及游戏内性能优化 | 开发中，尚未完成整体验证 |
| 模组兼容 | 完整原版完成后，计划适配 Fabric、NeoForge 等加载器 |

[批量翻译](docs/AUTOMATIC_TRANSLATION.md)已覆盖原版服务端全部带字节码的方法。[最近一次无账号启动](docs/MBEAN_CONSTRUCTOR_LAUNCH.md)停在洞穴藤蔓亮度回调的创建处。

## 文档

- [开发环境、命令与目录](docs/DEVELOPMENT.md)
- [设计与阶段安排](docs/DESIGN.md)
- [自动翻译与启动流程](docs/AUTOMATIC_TRANSLATION.md)
- [离线构建上下文视图](docs/ASSEMBLY_BUILD_VIEWS.md)
- [Vulkan 渲染设计](docs/VULKAN_RENDERER.md)
- [实现与验证记录](docs/IMPLEMENTATION.md)
- [历史进度与开发命令](docs/README_HISTORY.md)
