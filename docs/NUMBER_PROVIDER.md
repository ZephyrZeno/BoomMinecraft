# 整数转换和区域数据类加载（v986）

[上轮](JSON_VALUES.md)在 `JsonPrimitive.getAsInt()` 调用 `Number.intValue()` 时退出。
本轮把 10 个原版方法和一个动态类模板接入服务端汇编程序。随后发现，运行时能查到
JDK 区域数据提供类的名称，却无法用收到的字节定义该类。补齐定义后，五次运行停在断词资源类的初始化请求。
**服务端尚未完成启动，未创建世界。**

## 两份程序的启动结果

两组各启动八个独立的 Windows x64 进程，均直接运行汇编程序，无需账号，未使用 JVM 或 GraalVM 回退。
第二组沿用第一组的程序代码，只替换类定义和归档索引两个只读数据对象。

| 版本 | 次数 | `main(String[])` 阶段值 | 观察结果 | 退出码 |
| --- | --- | --- | --- | --- |
| 接入整数转换 | 7 | 1 / 1 / 0 | 类字节匹配失败，未记录缺失方法诊断行 | 70 |
| 补齐区域数据类定义 | 5 | 1 / 1 / 0 | 诊断行 11347 请求初始化 `sun/text/resources/BreakIteratorResources` | 86 |
| 第一组 1 次、第二组 3 次 | 4 | 0 / 0 / 0 | `MethodHandles$Lookup$ClassDefiner.defineClass` 在 PC 57 退出 | 70 |

这些次数仅描述本轮样本。两组都观察到 Log4j 的 JMX 警告和 `NoClassDefFoundError`，仍需排查。
标准错误为空不能排除标准输出中的报错。

## 怎样定位到区域数据类

第一组出错时保留的 Java 位置为 `String` 构造方法的 PC 10。四次独立观察发现，
运行时首次写入错误类型 20 后，指令位置都在 `boom_class_bytes_match` 内。
其中两次读到了相同的 5,012 字节输入，与本项目 JDK 的 `jdk.localedata` 模块中
`sun/util/resources/provider/NonBaseLocaleDataMetaInfo` 的原始类文件逐字节一致。

[类定义生成器](../scripts/runtime-module-provider-definition.py)核对模块、加载器、原始字节和两个引导类依赖，
将定义表从 1,106 行扩至 1,107 行，并重算 1,052 条归档记录的索引。反向检查可恢复旧表。
另一次独立观察确认，运行时已为该类发布一致的类对象，未预置初始化成功状态。
第二组留在 `MethodHandleAccessorFactory.slotCount` 的 Java 位置同样不足以定位原因。
从诊断行读回的目标为 `boom_batch_initialize_16710`。

## 本轮验证范围

- 在 1,066 个链接对象中逐一复核 76 个变更对象。程序包含 108 个动态类模板和 864 个槽位。
  [分派检查](../scripts/original-receiver-group-linked.py)核对两张表的 92 行和 28 个方法入口，
  包括已接入的 14 个、本轮新增的 10 个及仍保留明确诊断的 4 个。
- [异常表检查](../scripts/original-handler-linked.py)从程序读回三个方法的 12 条处理记录，
  包括 `LazilyParsedNumber.intValue()` 中按原始顺序匹配的两条 `NumberFormatException` 处理记录。
  712 项回归测试通过。另有 8,940 项只读反例检查通过。
- [初始化依赖检查](../scripts/original-initializer-stop-source.py)确认子类没有 `<clinit>`，
  父类 `BreakIteratorResourceBundle` 有一个。两类的 9 个方法已生成汇编并各汇编两次，对象文件逐字节一致。
  单独的对象仍缺 12 个导入，依赖选择已生成候选代码，尚未合入启动程序。
- 独立的诊断程序在失败后记录到三份相同的 1,098 字节动态类请求。
  新模板包含 8 个槽位、16 个方法、32 次调用。它尚未链接，仍需在正常启动中验证能否解决主方法前的退出。
