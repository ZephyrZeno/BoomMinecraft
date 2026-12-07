# 开发环境与入口

[中文首页](../README.md) · [English README](../README.en.md)

本页面向开发者。当前启动器尚不能启动完整游戏；验证范围见[实现与验证记录](IMPLEMENTATION.md)。

## 环境

需要 Rust 1.88+、Java 21 和 MSVC x64 工具。项目开发环境的新工具统一安装到 `D:\Dev`；原版输入、缓存与生成产物放在忽略的 `.boom`、`target` 和 `dist` 目录。

Java 21 用于原版输入处理和开发对照。交付的游戏执行路线使用自研字节码到汇编后端，不使用 JVM 或 GraalVM 回退。

## 开发命令

```powershell
cargo build --release --locked --bin boom
cargo test --locked --lib
.\target\release\boom.exe --help
```

这些命令用于构建和检查开发工具。玩家启动器只提供启动操作，输入准备、翻译和编译由启动流程自动完成。

配对汇编可使用 `scripts/paired-assembly-inputs.py` 创建共享存储的不可变输入；实际与规范路径仍分别执行汇编并保留独立对象。该工具只创建新路径，不覆盖或删除已有文件。

辅助构建与测试进程须无窗口启动，输出写入日志。构建、测试后先核对当前依赖，再清理确认无引用的旧生成产物；保留源码、原版输入、存档和必要验证回执。

## 目录

| 路径 | 内容 |
| --- | --- |
| `src/` | Rust 翻译器与开发工具 |
| `native/` | 汇编运行时与图形实现 |
| `launcher/` | 启动器 |
| `scripts/`、`tests/` | 构建、来源校验与测试 |
| `docs/` | 设计、实现记录与验证范围 |
