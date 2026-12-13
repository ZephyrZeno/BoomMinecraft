# 服务端启动中的长整数装箱（v991）

[上次运行](SERVER_NOGUI.md)有 5 次停在 `oshi.util.Memoizer.<clinit>()` 的第一条指令。现在能从那条指令生成无捕获的 `Supplier<Long>` 并执行它的汇编适配器。新对象尚未链接到服务端，最近一次完整程序的运行结果仍见上面的记录。

## 从原始调用生成代码

[请求提取器](../scripts/normal-lambda-long-supplier-projection.py)核对已选中的调用方、实际字节码位置和常量池项。此次项号为 53，指向标准的 `LambdaMetafactory.metafactory`。在现有的原版方法中，只有 `queryExpirationConfig()J` 需要补译。翻译器从原始类文件读取目标和装箱方法，不依赖 OSHI 的名称、项号或配置值。

[生成器](../scripts/normal-lambda-long-supplier-source.py)仅接受无捕获、无实参、同一宿主类的静态 `()J` 目标。它要求通过宿主加载器解析到原始 `java.base` 中的 `Supplier`、`Long` 和 `Object`，并复核方法访问权限、类来源及代码摘要。类加载或变换后，需要重新验证这些条件。

| 生成的 `get()` 字节码偏移 | 操作 |
| --- | --- |
| 0 | 初始化目标类并调用原始静态方法，返回 `long` |
| 3 | 保存完整的 64 位结果，初始化 `Long` 并调用原版 `Long.valueOf(long)` |
| 6 | 用 `areturn` 返回装箱后的对象引用 |

[汇编后端](../scripts/normal-lambda-long-supplier-runtime-source.py)用一个 64 位参数槽传递 JVM 中占两个槽的 `long`。每次类初始化和调用后都检查错误码及待抛异常。清理栈帧时保留首次错误。原调用方为类初始化方法，因此分别核对类初始化入口和方法体。

## 已验证的范围

- 805 项开发工具测试通过，包含[原始调用、生成类及异常输入检查](../tests/normal_lambda_long_supplier_source.py)。
- [原生测试](../tests/normal_lambda_long_supplier_native.py)直接执行了生成的 Win64 工厂、构造方法和 `get()`。101 项检查覆盖了零、正负边界、跨 32 位的数值和异常清理。测试中的 Java 被调方法、堆与跟踪服务使用受控汇编替身，尚未验证实际配置计算。
- 候选类新增三个方法和一个异常根槽，无捕获字段。19 份运行时数据和其余候选对象经过独立汇编对照。25 个候选对象中，22 个替换旧对象，3 个新增。与已有程序的符号比对未发现重复定义或旧符号丢失。

还需要更新类型容量、异常根注册、类加载和方法元数据，链接并核验原生程序，再用 `nogui` 运行。尚未确认服务端能通过此次初始化，也未验证世界创建、客户端、启动器完整流程或游戏内优化。
