# 按原始继承关系读取 WMI 类型编号（v1114）

[上一步](JNA_WBEM_PROPERTY.md)已通过汇编调用 `IWbemClassObject::Get`。这次把原版依赖库中的 `IntByReference.getValue()I` 编译进同一份 Windows x64 开发映像，保留了 JNA 对不同指针类型的分派。

## 继承与覆盖

`WmiQuery.enumerateProperties` 在字节码偏移 325 处调用该方法。它先取出指针，再从偏移 0 读取整数。两个步骤都有原始调用表可供核对。

| 字节码偏移 | 原始调用 | 链接检查 |
| --- | --- | --- |
| 1 | `IntByReference.getPointer()` | 父类 `PointerType` 声明此方法，核实声明类、方法索引、签名和字节码摘要，保留表内 150 项 |
| 5 | `Pointer.getInt(long)` | 新增调用点，复用 12 项原表，包括 `Memory` 等子类的覆盖 |

[链接检查](../scripts/original-retained-invocations-linked.py)只对已验证的 `invokevirtual` 采用这条继承查找规则。[回归测试](../tests/original_retained_invocations_linked.py)涵盖缺失声明、错误的类层次记录、签名或摘要不符、特殊调用以及子类覆盖。映像核对了入口、上述两个调用及四个目标。表中保留的目标不代表本次都执行过。

## 实际启动结果

- 使用自研后端的开发映像连续三次进入原版服务端 `Main.main nogui`。每次 WMI 属性读取均成功，返回的 VARIANT 类型及 CIM 类型均为 8。此前类型编号读取处的诊断没有再出现。
- 三次均在 `WTypes$BSTR.getValue()` 偏移 16 的 `Pointer.getInt(-4)` 处遇到一次标量读取拒绝，退出码为 70。后续偏移 27 的 `getByteArray` 尚未接入。验证记录没有采集属性字符串内容。
- 每次均在所属线程清理一个 VARIANT、释放一个结果对象，跟踪的 219 次原生分配均释放。退出时仍记录一个未释放的监视器，另有两个类初始化失败记录。
- 427 项专项测试和 2,401 项回归测试通过，两组有重叠。映像选择了 95,176 个含依赖库的方法。数量不代表游戏完成比例。

本轮未使用账号、JVM 或 GraalVM 回退。服务端尚未就绪，未验证创建世界、客户端、Vulkan 整体渲染或游戏内性能。下一步只允许读取仍归当前线程持有的 BSTR 长度及其有效字节范围。
