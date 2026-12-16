# 读取 WMI 返回值类型（v1122）

在[按行取值](JNA_WBEM_VALUE.md)之后，原版 `WmiUtil.getStr` 还需要检查 Windows 返回值的类型。自研后端翻译了 `WmiResult.getVtType(Enum)` 的 17 字节原始代码，保留 7 个字节码位置。两次汇编生成的目标文件逐字节一致。

## 类型转换

[链接校验器](../scripts/original-retained-invocations-linked.py)按原始类文件中的方法序号、字节码和常量池解析 `checkcast`，使用调用方的类加载器查找目标类型。在链接后的 x64 程序中，它逐处核对传给汇编运行时的类型表、目标类型和调用上下文。三个方法共用同一个转换函数。

| 方法 | 偏移 10 处应转换到的类型 | 后续操作 |
| --- | --- | --- |
| `getCIMType` | `java.lang.Integer` | 取 CIM 类型编号 |
| `getValue` | `java.util.List` | 按行号取值 |
| `getVtType` | `java.lang.Integer` | 取 VARIANT 类型编号 |

新方法复用 `Map.get` 的 1,812 行分派表和已编译的 `Integer.intValue`。表内 397 个不同目标中，33 个已有实现，364 个仍保留诊断。没有删减接收者或错误行。

## 启动验证

三次独立运行都从自研汇编入口进入 1.21.1 原版服务端 `Main.main nogui`，未使用 JVM 或 GraalVM 回退。每次均越过 `getVtType`，主动清理 WMI 和 COM 资源，释放了跟踪的全部 236 次原生分配，未遗留监视器。仍有两条类初始化失败记录。

### 下一处停点

三次都在 OSHI 的 `AbstractCentralProcessor.orderedProcCaches` 偏移 6 执行 `invokedynamic` 时停止，退出码为 86。这个调用创建用于排序的取值函数，实际排序尚未执行。

[Lambda 依赖分析](../scripts/original-entry-lambda-batch.py)从原始类文件确认了 `LambdaMetafactory.metafactory` 和静态实现 `lambda$orderedProcCaches$2`。该实现有六处方法调用。

- `getLevel`、`getType` 和 `getCacheSize` 的方法体已编译，还需要三个调用入口和三张接收者分派表。
- `ordinal` 的符号引用指向缓存类型枚举。沿原始继承链查找到已编译的公共 `final` 方法 `java.lang.Enum.ordinal`，可以直接调用。
- `Integer.highestOneBit` 和 `Integer.valueOf` 已编译。

已生成静态实现的翻译请求。Lambda 工厂及以上三个入口还未接入程序。

## 测试

[4 项新测试](../tests/original_retained_invocations_linked.py)覆盖连续类型转换、无效目标、旧调用方数据和错误的链接参数。另有 [5 项 Lambda 测试](../tests/original_entry_lambda_batch.py)覆盖继承查找、新入口和分派表。588 项专项测试和 2,470 项回归测试通过，两组有重叠。编译清单共 95,180 个方法，包含 JDK 和依赖库。

仍未验证服务端就绪、客户端主菜单、创建世界、完整启动器流程或游戏内多核和 Vulkan 性能。
