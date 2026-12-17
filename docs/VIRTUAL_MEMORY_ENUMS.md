# 虚拟内存查询的枚举方法（v1157）

三次无账号运行均进入原版 1.21.1 服务端 `Main`，越过了 `MethodHandle.linkToStatic` 的旧停点。现在执行到 OSHI 查询性能计数器时的 `getInstance()` 调用，服务器仍未就绪。

## 上一版的调用为什么失败

[上一版](PERFMON_REGISTRY.md)停在 `DirectMethodHandle$Holder.invokeStatic` 的字节码位置 9。用同一份旧程序做了一次探索和两次独立诊断。首次分析把错误传播时的重复写入也算成新错误。后两次区分了首次写入和后续传播，两次都确认签名匹配成功，进入静态方法分派。

运行时已经解析到 `PagingFile$PagingPercentProperty.values()`。当时普通 Java 调用表的第 414097 行对应方法 521316，状态为 0，两个入口都为空。诊断仅用于定位，未写入 Java 对象或执行上下文，不计入新版本的三次启动。

## 从真实请求扩展到同批方法

[枚举方法识别器](../scripts/original-enum-values-source.py)现在支持在一批已有来源记录的类字面量中查找同包的其他调用类。启用该选项时会核对加载器、来源文件和类摘要，并回到已选方法的原始字节码，逐项比对 `ldc` 或 `ldc_w` 指令、常量池和代码摘要。

| 原始枚举 | 纳入依据 | 克隆常量池索引 |
| --- | --- | --- |
| `PagingFile$PagingPercentProperty` | 旧程序实际请求的目标 | 11 |
| `MemoryInformation$PageSwapProperty` | 从同一批原始类字面量推导 | 14 |

两个原始 `values()` 方法各有 10 字节。自研后端为每个方法生成静态数组读取、克隆、类型转换和返回指令。[链接检查](../scripts/original-enum-values-linked.py)分别核对了数组字段、类型和克隆入口。只有这两行调用表从空缺变为可调用。第二个方法的执行情况需要单独的运行证据。

## 新版本实际运行

在隔离目录以 `nogui` 参数启动 Windows x64 服务端，全程未读取账号文件，也未使用 JVM 或 GraalVM 回退。

三次均以退出码 86 自行退出。`PerfCounterQuery.queryValuesFromPDH` 在字节码位置 74 调用 `PdhCounterProperty.getInstance()`，三个报告都指向 `PagingFile$PagingPercentProperty` 的具体实现。该方法有 5 字节原始代码，尚未选入本次构建。

每次均成功读取两次 Windows 性能信息，完成 119 项注册表请求，关闭 23 个键，原生内存分配与释放各 1,391 次。未遗留监视器。就绪类数量依次为 2,731、2,732、2,731，差异原因待查，类 5112 和 51463 的失败记录仍然存在。

下一步将核对两个枚举的 `getInstance()` 和 `getCounter()` 实现及其接口分派，继续使用原版代码。

## 验证范围

本次选入 95,257 个原始方法，含 JDK 和依赖库。主程序链接了 1,381 个目标文件，复用 1,378 个。汇编运行时 DLL 保持不变。链接器仍报入口导出警告 LNK4216，已核对可执行文件入口。

[测试](../tests/original_enum_values_source.py)覆盖批处理开关、宽常量索引、跨包与跨来源隔离、过期字节码位置、原始类和选入代码变更。274 项定向测试与 2,870 项回归测试通过，两个集合有重叠。
