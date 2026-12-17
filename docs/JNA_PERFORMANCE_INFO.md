# Windows 性能数据读取（v1155）

三次无账号实测中，原版 1.21.1 服务端都越过了[上次的停点](PSAPI_STARTUP.md)。汇编运行时每次调用两次 Windows 的 `GetPerformanceInfo`，六次都取得了有效结果。随后，OSHI 在查询交换文件使用量时触发类初始化失败。三个进程都以退出码 70 自行退出，未达到服务器就绪或创建世界的阶段。

## 汇编实现

[汇编服务](../native/providers/jna_performance_info.asm.inc)核对已注册的模块、函数和 JNA 参数，要求目标为可写的已登记内存，再通过固定的 `psapi.dll` 导入调用 [GetPerformanceInfo](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-getperformanceinfo)。Windows x64 上的 [PERFORMANCE_INFORMATION](https://learn.microsoft.com/en-us/windows/win32/api/psapi/ns-psapi-performance_information) 占 104 字节。成功时检查结构长度和页大小，失败时立即保存系统错误码。两条路径都释放借用的内存与库引用。

[构建工具](../scripts/jna-performance-info.py)把服务接到现有的 JNA 整数调用入口。更新的两个汇编单元各组装两次并核对目标文件。链接使用 1,380 个目标文件，复用 1,378 个。验证了可执行文件中的代理分派、服务入口、系统导入和报告位置。链接器仍报入口导出警告 LNK4216，已核对程序实际入口。

## 三次实际启动

在隔离目录中运行同一份 Windows x64 原生程序，传给服务端的参数为 `nogui`。未读取登录会话，未使用 JVM 或 GraalVM 回退。

| 每次启动的观察项 | 结果 |
| --- | --- |
| 服务端入口 | 进入原版 `Main`，没有正常返回 |
| Windows 性能查询 | 请求、成功、结果确认各 2 次，内存借用与归还各 2 次 |
| 注册表 | 完成 110 项请求，拒绝 1 个键路径，20 个已打开的键全部关闭 |
| 清理 | 跟踪的原生内存分配与释放各 1,377 次，5 个库句柄全部释放 |
| 类初始化 | 就绪数量依次为 2,728、2,729、2,728，三个失败记录一致 |

就绪数量相差一个的原因尚未确认。三次退出时，最外层位置都为 `PagingFile.querySwapUsed` 的首条指令，读取 `PerfmonDisabled.PERF_OS_DISABLED`。新失败的类是 `PerfmonDisabled`。前两轮已有的 5112、51463 两条失败记录仍在。

## 下一步

原始字节码显示，初始化过程会检查 `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\<服务>\Performance` 下的 `Disable Performance Counters`，涉及 `PerfOS`、`PerfProc` 和 `PerfDisk`。本轮只观察到打开键时的拒绝，未记录实际路径，也未读到值。下一轮将限制只读访问范围并检查值存在、值缺失和拒绝访问时的行为。

## 验证范围

[独立汇编测试](../native/probe/jna_performance_info_probe.asm)重复三轮，每轮 13 项，覆盖成功调用、无效参数、未支持的请求和内存边界。另一份独立测试将传入系统调用的长度置零，核对失败时的错误码和清理。二者均单独计数。

[专项测试](../tests/jna_performance_info.py)随 202 项定向测试一起通过。另有 2,863 项回归测试和 129 项 Rust 测试通过，测试集有重叠。首次分析启动日志时引用了旧的构建目录，修正后重新校验了同三次运行的原始报告。没有增加游戏运行次数。
