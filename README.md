# BoomMinecraft

**简体中文（默认）** | [English](README.en.md)

面向 **Minecraft Java 版 1.21.1 · Windows x64** 的实验性项目，包含 [BoomAOT 自动翻译器](docs/AUTOMATIC_TRANSLATION.md)、汇编运行时与启动器。

BoomAOT 将 Java 字节码提前编译为 x86-64 汇编。目标是在启动时自动完成翻译、运行时适配和链接，游戏逻辑、运行时、Vulkan 渲染及游戏内优化全部使用汇编。

> **开发中，尚不能完整启动原版游戏或进入世界。**

## 当前状态

| 部分 | 状态 |
| --- | --- |
| 原版客户端 | [无账号启动诊断](docs/DEVELOPMENT.md#原版客户端入口)已执行到原版客户端的必填参数检查，因缺少 `accessToken` 停止，尚未显示主菜单 |
| 原版服务端 | 无账号测试已进入服务端 `Main`，尚未完成启动和世界创建 |
| 汇编 Vulkan 渲染及游戏内性能优化 | 开发中，尚未完成整体验证 |
| 模组兼容 | 完整原版完成后，计划适配 Fabric、NeoForge 等加载器 |

[批量翻译与自动适配](docs/AUTOMATIC_TRANSLATION.md) · [原生启动验证记录](docs/MBEAN_CONSTRUCTOR_LAUNCH.md)

## 文档

- [开发环境、命令与目录](docs/DEVELOPMENT.md)
- [设计与阶段安排](docs/DESIGN.md)
- [自动翻译与启动流程](docs/AUTOMATIC_TRANSLATION.md)
- [离线构建上下文视图](docs/ASSEMBLY_BUILD_VIEWS.md)
- [Vulkan 渲染设计](docs/VULKAN_RENDERER.md)
- [实现与验证记录](docs/IMPLEMENTATION.md)
- [历史进度与开发命令](docs/README_HISTORY.md)
