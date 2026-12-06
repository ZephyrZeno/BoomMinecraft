# BoomMinecraft

**简体中文（默认）** | [English](README.en.md)

面向 **Minecraft Java 版 1.21.1 · Windows x64** 的实验性字节码到汇编编译器、汇编运行时与启动器。

> **开发中，尚不能完整启动原版游戏或进入世界。**

## 项目方向

- 使用自研 Java 字节码到 x86-64 汇编后端。
- 游戏逻辑、运行时及游戏中的多核、GPU、内存优化全部使用汇编；翻译器、构建工具和启动器可使用其他语言。
- 图形交付后端采用自研汇编 Vulkan，着色器转换与编译纳入启动流程。
- 启动器面向玩家只负责启动游戏，自动完成输入准备、翻译和编译。
- 先完成完整原版，再推进模组兼容；提前设计加载、变换与优化失效边界。

## 当前状态

| 部分 | 状态 |
| --- | --- |
| 自研编译链与汇编运行时 | 已执行部分真实原版代码，持续补齐启动依赖 |
| 完整原版启动与世界创建 | 尚未完成 |
| 汇编 Vulkan 渲染及游戏内性能优化 | 开发中，尚未完成整体验证 |
| 模组兼容 | 后续阶段，边界设计中 |

最近一次原版入口验证及未完成项见[启动验证记录](docs/PRIVATE_INSTANCE_HANDLE_DISPATCH.md)。子集测试、开发探针和 JDK 对照不代表完整游戏启动成功。

## 文档

- [开发环境、命令与目录](docs/DEVELOPMENT.md)
- [设计与阶段安排](docs/DESIGN.md)
- [自动翻译与启动流程](docs/AUTOMATIC_TRANSLATION.md)
- [Vulkan 渲染设计](docs/VULKAN_RENDERER.md)
- [实现与验证记录](docs/IMPLEMENTATION.md)
- [历史进度与开发命令](docs/README_HISTORY.md)
