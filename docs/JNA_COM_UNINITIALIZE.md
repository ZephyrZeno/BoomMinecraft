# 在原版调用位置完成 COM 反初始化（v1119）

[上一步](JNA_WBEM_RELEASE.md)已释放三类 WMI 接口，但查询结束后仍有一次不支持的无返回值调用。三次启动均已核实，JNA 当时请求的是 `Ole32.CoUninitialize()`。

## 调用和清理

[构建工具](../scripts/jna-com-uninitialize.py)核对 OSHI 的 `queryWMI`、`unInitCOM`、JNA 的 `Function.invoke` 与原始 `Native.invokeVoid`，并核实 Windows SDK 声明。最终程序的主动调用和退出清理位于不同位置，共用同一个 `ole32.dll` 导入。

[汇编运行时](../native/providers/jna_com_uninitialize.asm.inc)核对库、导出名称、函数地址和空参数数组。线程必须持有匹配的初始化记录。运行时在调用系统函数前暂时阻止重入并释放库表锁，每次只减去一次有效初始化。若仍持有 WMI 接口或属性值，运行时拒绝最后一次反初始化。退出清理负责剩余次数。

## 三次无账号启动

原版服务端 `Main.main nogui` 通过自研 x64 汇编入口执行，无 JVM 或 GraalVM 回退。每次结果如下。

| 检查 | 结果 |
| --- | --- |
| 首个 WMI 查询 | 读取并清理属性值，主动释放结果、枚举器和服务对象各 1 次 |
| COM | 在同一线程成功初始化和主动反初始化各 1 次，退出补充反初始化 0 次 |
| 退出 | 跟踪到的 236 次原生分配全部释放，未释放监视器从 1 个降到 0 个，仍有 2 条类初始化失败记录 |
| 新停点 | `WmiUtil.getString` 偏移 2 调用尚未编译的 `WmiResult.getCIMType(Enum)`，退出码 86 |

三次的诊断均指向同一个原始方法。它的 17 字节代码在偏移 5 调用 `Map.get`，偏移 13 调用 `Integer.intValue`。已生成包含该方法及两处调用的翻译请求。

## 测试

[原生测试](../native/probe/jna_com_uninitialize_probe.asm)使用真实 Windows COM 初始化和反初始化，连续通过 3 次，覆盖嵌套引用、仍在使用的对象、重复调用、重新初始化及退出清理。[回归测试](../tests/jna_com_uninitialize.py)核实主动释放和退出清理的计数。525 项专项测试、2,447 项回归测试和 129 项翻译器测试通过，专项和回归有重叠。

服务端尚未就绪，仍未进入主菜单或世界。没有验证完整客户端、Vulkan 游戏画面或游戏内多核性能。
