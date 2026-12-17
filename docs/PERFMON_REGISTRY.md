# 性能计数器配置读取（v1156）

原版 1.21.1 服务端的三次无账号启动都越过了[之前的注册表停点](JNA_PERFORMANCE_INFO.md)。每次都在 `DirectMethodHandle$Holder.invokeStatic` 调用 `MethodHandle.linkToStatic` 时留下相同的退出位置。三次均以退出码 70 自行结束，服务器尚未就绪。

## 实际启动结果

同一份 Windows x64 原生程序在隔离目录运行三次，传给原版服务端的参数为 `nogui`。未读取登录会话，未使用 JVM 或 GraalVM 回退。下表为每次启动的计数。

| 观察项 | 上一版 | 本版 |
| --- | --- | --- |
| 注册表请求完成数 / 请求数 | 110 / 111 | 119 / 119 |
| 被拒绝的键路径 | 1 | 0 |
| 打开并关闭的键 | 20 | 23 |
| 返回值不存在的查询 | 2 | 5 |
| 原生内存分配与释放次数 | 各 1,377 | 各 1,391 |
| 成功读取 Windows 性能数据 | 2 次 | 2 次 |
| 类初始化失败记录 | 3 条 | 2 条 |

新版本每次都归还了全部 199 次注册表内存借用。退出时没有遗留注册表句柄。就绪类数量依次为 2,731、2,730、2,732，差异原因待查。`PerfmonDisabled` 的失败记录消失了，类 5112 和 51463 的失败记录仍然存在。

## 新支持的只读查询

[汇编读取器](../native/providers/jna_registry.asm.inc)沿用现有的本机只读权限检查，按完整 UTF-16 路径识别 `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\<服务>\Performance`。服务名仅允许 `PerfOS`、`PerfProc` 和 `PerfDisk`，只折叠 ASCII 大小写。对这些句柄仅开放 `Disable Performance Counters` 的值查询和句柄关闭。

本机单独的只读检查确认三个键均存在，都没有该值。这与运行报告中新增的三次“值不存在”一致。报告仅保留计数，不记录实际路径。本轮未验证配置值存在时的 `RegGetValue` 调用，也没有修改系统配置。

## 下一处调用

三次报告都指向 JDK 的 `DirectMethodHandle$Holder.invokeStatic(Object)`，方法编号 45985，字节码偏移 9。该处的 `invokestatic` 引用常量池第 350 项，签名为 `MethodHandle.linkToStatic(MemberName)Object`。

核对原始字节码、生成的汇编和最终程序，确认调用点经 `boom_batch_call_4904_350_184` 传入签名，进入[共享查找逻辑](../native/kernels/mhn_intrinsic_signature.asm.inc)。程序包含相应的签名数据和[查找函数](../native/kernels/mhn_intrinsic_owner_signature.asm.inc)。当前报告无法判断运行时是否匹配到记录，也没有记录 `MemberName` 的具体目标。下一步需要区分查找失败与目标调用失败。

## 验证范围

只替换了 1 个汇编目标文件，复用其余 1,379 个。对变更单元重复组装，核对最终程序的实际入口、只读注册表服务和系统导入。链接器仍报入口导出警告 LNK4216。

[独立汇编测试](../native/probe/jna_registry_probe.asm)运行三轮，覆盖三个服务、路径大小写、截断、嵌入空字符、错误根键、写入权限拒绝、值名隔离及句柄释放。另有 228 项定向测试、2,863 项回归测试和 129 项 Rust 测试通过。测试集有重叠，汇编测试不计入原版启动次数。
