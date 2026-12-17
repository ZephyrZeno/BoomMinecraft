# 性能计数器布尔字段读取（v1166）

三次无账号运行都进入原版服务端 `Main`，退出位置从 `queryCounter()` 调用布尔读取方法移到 JDK 的 `ClassDefiner.defineClass`。

## 为什么要区分字段与返回值

[上一版](OSHI_REFERENCE_CLOSE.md)三次停在 `PerfCounterQueryHandler.queryCounter` 的字节码位置 41。原始调用指向 `PerfDataUtil$PerfCounter.isBaseCounter()Z`。该方法读出 `baseCounter` 字段，让调用方决定查询哪个计数值。

[字段读取识别器](../scripts/original-field-getter-source.py)现在区分 Java 布尔字段与整数字段。两者都使用 `ireturn`，但布尔字段只占一个字节。[链接检查](../scripts/original-int-getter-linked.py)要求 x64 程序通过 `movzx eax, BYTE PTR [rax]` 读取该字节，再由 `and eax, 1` 取最低位并用 `eax` 返回。字段映射 190582、接收类型、异常出口和返回位置都已核对。

[批量选择测试](../tests/original_int_getter_batch.py)和[机器码测试](../tests/original_int_getter_linked.py)新增五项检查，涵盖布尔方法与引用方法混合选择、描述符不符、符号扩展、越过字段边界以及错误的字段宽度、返回掩码与跳转偏移。完整回归通过 2,964 项，其中含 470 项专项检查。链接仍报告 LNK4216 警告，导出入口已核对。

## 无账号原生启动

本版从原始字节码新增一个方法 `isBaseCounter()`，共选入 95,273 个带方法体的方法，包含 JDK 和依赖库。三次 `nogui` 运行都成功开启性能查询、添加计数器并完成一次带时间戳的采样。原始计数值的读取次数仍为 0。就绪类数依次为 2,742、2,741、2,742，类 5112 和 51463 仍有初始化失败记录。每次退出清理释放一个监视器，原生分配和释放各 1,399 次，清理后没有存活的原生内存块。

三次均以 70 退出。上下文为 `kind 20`、方法 47313、字节码位置 57，对应 `MethodHandles$Lookup$ClassDefiner.defineClass` 调用 `JavaLangAccess.defineClass`。调用方已编译，没有缺失方法诊断行。接下来要捕获类定义请求，确定哪一步未获运行时支持。

服务端尚未就绪。世界创建、客户端画面、启动器一键启动和游戏内性能仍需验证。
