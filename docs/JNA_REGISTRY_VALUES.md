# 读取处理器注册表值（v1132）

原生服务端已越过 [v1131 的停点](JNA_REGISTRY_ENUMERATION.md)。三次无账号 `nogui` 启动都进入原版 `Main.main`。每次都通过 Windows 读取了第一项处理器信息，随后在 JNA 把返回数据转换为 Java 字符串时退出。当前服务端尚未就绪。

## 从查询长度到读取数据

[汇编运行时](../native/providers/jna_registry.asm.inc)通过 `Advapi32.RegQueryValueExW` 读取数据。它只接受现有只读处理器分支中由运行时持有的键，以及原版依赖使用的四个值名。每次调用都会检查模块、函数、实参数量和内存范围。运行报告只包含状态和计数。

根据 [Windows 接口约定](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryvalueexw)，首次调用可将数据指针留空以查询字节数。读取时，汇编先核对目标内存容量，再把已检查的长度副本交给 Windows。缓冲区不足时会保留系统返回的错误码和所需长度。

| 验证范围 | 结果 |
| --- | --- |
| 三次原版服务端启动 | 每次成功枚举 32 个处理器子项，查询 1 次值大小并读取 1 次数据。38 个注册表请求全部完成 |
| 每次退出清理 | 45 次内存借用全部归还，2 个注册表句柄全部关闭。跟踪到的 280 次原生内存分配均已释放 |
| [独立汇编测试](../native/probe/jna_registry_probe.asm) | 三次通过，覆盖真实字符串与整数读取、缓冲区不足、容量越界、非法值名及句柄回收。原版启动尚未执行到整数读取 |
| [构建和报告校验](../scripts/jna-registry.py) | 比对本地 JNA 声明、调用点、内存布局和 Windows SDK。保留旧版报告读取支持，新增对大小查询、数据读取和失败计数的检查 |
| 自动测试 | 129 项 Rust 测试、586 项专项测试、2,541 项回归测试通过。专项和回归范围有重叠 |

## 当前缺口

三次运行都在 `Advapi32Util.registryGetStringValue` 的字节码位置 192 调用 `Memory.getWideString(long)` 时退出，退出码为 86。自动分析继续追踪到 `Pointer.getWideString(long)` 和原生声明 `Native.getWideString(Pointer, long, long)`。最后一个方法需要汇编运行时从有效内存中读取 UTF-16 并构造 Java 字符串。

自研后端已离线翻译两个 Java 方法的 22 字节原始代码，覆盖 14 个字节码位置。两份目标文件分别经过重复汇编比对。9 个外部符号中，8 个能在当前程序中找到，剩余 1 个对应上述原生声明。两个方法尚未链接进实际启动程序。

上述结果只覆盖 Windows x64 上的服务端启动路径。本轮未使用 JVM 或 GraalVM 回退，没有读取账号文件，也没有进入世界或测试游戏内性能。
