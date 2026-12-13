# 断词器缓存与文本设置（v989）

[上一轮](RESOURCE_ACTION.md)的规则校验程序在创建断词器缓存时退出。本轮从这个实际调用点读取原始字节码，沿完整接收者表发现缺失的方法，再由自研编译器批量生成 Windows x64 汇编。

## 两份程序的运行结果

| 构建 | 新增的原版方法 | 实际退出位置 |
| --- | --- | --- |
| 断词器复制 | 6 个，包括 `clone()`、构造方法和 `reset()` | 8 次都在 `BreakIterator.setText(String)` 的字节码偏移 9 处调用 `setText(CharacterIterator)`，诊断行 54042 |
| 文本设置 | 25 个，包括 3 个 `setText` 实现及字符迭代器方法 | 7 次停在命令行帮助排版代码的 `BreakIterator.first()` 调用处，另 1 次在主方法前退出 |

第二组有 7 次进入了原版服务端 `main(String[])`。它们都在 `joptsimple.internal.Columns.piecesOfEmbeddedLine` 的字节码偏移 30 请求 `RuleBasedBreakIterator.first()`（UID 149164），诊断行 54037，退出码 86。

另 1 次在 `MethodHandles$Lookup$ClassDefiner.defineClass` 的偏移 57 调用 `JavaLangAccess.defineClass` 时退出。主方法阶段为 `0/0/0`，退出码 70，未记录缺失方法诊断行。[v986](NUMBER_PROVIDER.md) 也观察到过这个位置。当前记录不足以确定具体原因。

检查排版方法的后续字节码还发现了两处 `next()` 调用。下一批 6 个方法已经生成汇编，两次独立汇编得到的 COFF 对象一致。还有两个虚调用分派入口待接入，这批方法尚未链接或执行。

## 如何发现依赖

- [调用遍历工具](../scripts/original-invocation-batch.py)核对实际调用者、字节码偏移和常量池成员。每个未选中的方法只进一次队列，保留接收者、错误行和循环调用。达到批次大小限制后，剩余方法单独列出。运行时仍按接收者分派。
- 第一批的 `CharacterIterator.clone()` 有 9 个接收者，共用 5 个实现。2 个已经可用，另 3 个与外层方法一起翻译。最终程序保留已有的汇编 `Object.clone()` 服务。
- 第二批只沿直接调用能找到 2 个方法。加入嵌套分派后找到 25 个。17 个字节码调用位置共用 15 个分派入口和 9 张表。另一个动态调用使用 `StringConcatFactory` 构造位置错误消息。[汇编核验工具](../scripts/original-selected-method-replay.py)按原始拼接方案复核只读数据、调用者和调用过程。

## 验证范围

两批共翻译 951 字节原始方法体，覆盖 509 个字节码指令位置。第二份程序链接 1,081 个对象，核对了 9 个变更对象、4 个沿用对象以及汇编运行时的字符串拼接导入。开发工具通过 779 项测试。另对两份程序的只读数据做了 3,280 次单字节改动，均由核验工具拒绝，磁盘上的程序保持不变。

16 个独立的 Windows x64 进程通过无窗口命令行启动，未读取账号文件，未回退至 JVM。标准输出仍有 Log4j 的 JMX 与 `NoClassDefFoundError` 日志。没有验证完整服务端启动、世界创建、客户端、启动器自动流程、汇编 Vulkan 渲染或游戏内性能优化。
