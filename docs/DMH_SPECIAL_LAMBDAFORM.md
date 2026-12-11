# DMH special 调用：类型数据流到真实汇编映像

## 当前结论

Minecraft Java 版 1.21.1 启动过程中实际生成的 941 字节
`java/lang/invoke/LambdaForm$DMH` 已翻译并接入当前汇编映像。
真实原版入口定义并初始化了新增隐藏 Class 116204；这仍不是完整游戏启动。
运行结果为 System 111 / Main 000，自然退出 70，清理标志 7、原生错误 0。
全部 14 个旧具名代理及原有线程、GC、监视器、资源报告检查保留。

## 本次实现

- 按完整原始类型数据流识别 `invokeSpecial(Object,Object,Object,int)V`：
  入口 18 字节 Code、初始化 12 字节 Code，不固定 PC、临时局部变量位置或操作码序列。
- 保留原版 `DirectMethodHandle.internalMemberName` 返回值，经原始 cast
  传给 `MethodHandle.linkToSpecial(Object,Object,int,MemberName)V` 的控制尾参。
  静态调用没有额外插入 MethodHandle receiver。
- 原有自研后端已覆盖这条 Object/int/void 发射路径，本轮没有修改 Rust 或原生运行时，
  继续使用与当前 447 项 Rust/native 输入一致的编译器。不是 JVM/GraalVM 回退。
- int 局部变量与参数不进入引用根映射；void 调用不把残留 RAX 当成返回对象。
  ClassData 初始化、首个错误与异常边界通过原有汇编路径处理。
- 新增 8 份来源绑定的完整 kind3 BSGN 签名，不冒充 raw MHSI 请求。
  旧签名重新绑定当前 BSPC 域，消费者账本共 300 份 ABI1 key、1 个 ABI2 消费者，
  便于下一次命名空间扩展继续覆盖本次新增项。
- DMH 查询与隐藏帧投影保持原始 Code、隐藏标志及全部物理目录行。
  对已生成的 Python 投影直接绑定其实际 code 对象，避免按合成文件名重新检查源码时还原旧门禁。
  旧 MH 规则和既有运行时过程不放宽。

对应长期工具：
[数据流与预约](../scripts/derived-lambdaform-special-source.py)、
[启动准备](../scripts/generated-special-lambdaform-prepare.py)、
[支持绑定](../scripts/derived-lambdaform-special-support-source.py)、
[Context 传递](../scripts/derived-lambdaform-special-context-source.py)、
[运行时元数据](../scripts/derived-lambdaform-special-runtime-source.py)、
[集成与签名](../scripts/hidden-special-integration-source.py)、
[完整查询目录](../scripts/hidden-special-query-source.py)。

## 验证范围

| 检查 | 结果与限制 |
| --- | --- |
| 原始类型数据流 | 23 项，含旧 Object/int special 输入和合法局部变量变体 |
| 支持绑定 | 17 项损坏输入拒绝 |
| 准备器 | 23 项结构、10 项观察/父映像绑定拒绝 |
| 受控汇编执行 | 456 项；覆盖 int 边界值、32 位截断、真实 void、MemberName 尾参及首错保留；不等于真实游戏/MH 堆执行 |
| 集成与 full key | 24 项，包括真实帧来源与完整签名/调用体检查 |
| Class 查询 | 16 项，包括五种物理目录和旧过程不变检查 |
| 独立汇编 | 67 组 actual/canonical、134 次 ML64；另 1 份只读 COFF |
| 当前实际映像 | 873 个链接对象，68 个变更对象完整物化、重定位闭包；3 项只读损坏视图被同一验证器拒绝 |
| 原版入口与类状态 | 原版自然运行；独立单进程首错观察确认新隐藏类已定义/初始化，不从类状态推断特定非 clinit 方法体完成 |

当前命名空间：116212 类型、549254 方法、196654 字段，
57 份隐藏模板、456 个槽、14 个具名类。
根目录为 123 个 span，其中 113 个 selected span、
55233 个 selected cell；本次新增 16 个 ClassData/失败根单元。
原版 Code 选择仍为 92506 个方法、45315 个类状态，本轮没有新增原版方法或原生实现。

## 下一真实边界

再次捕获的原始 Classfile 为 812 字节：
`reinvoke(Ljava/lang/Object;Ljava/lang/Object;I)V；<clinit>()V`。
观察保留该进程的原始参数与类状态；捕获发生在已核对的 Context.kind 写入之后，
不是 clean Context。与当前全部 57 份模板逐字节比较，
匹配索引为 `[]`；不把新模板缺口说成槽位耗尽。
该请求尚未被本次交付接入。

本机验证回执位于忽略目录 `.boom/dmh-special-void-int-v899-a` 与
`.boom/dmh-special-void-int-integration-v900-a`，不上传游戏输入、运行输出或大体积生成物。
开发宿主曾在旧 MH 专用门禁和 BSPC 路径身份比较处停下；保留失败日志，修复后仅续接未完成步骤，
已成功的汇编、Code 翻译与 586 次旧签名原生归一化调用未重复运行。

## 存储与未完成项

核对哈希和引用后，将本轮 66 份重复生成 ASM 输入与已验证副本硬链接共享，保留全部路径与内容哈希，
独立的 actual/canonical 对象不变。该清理时观测可用空间增加约 0.961 GiB，
不是游戏内存或运行性能优化。没有删除源码、原版输入或存档，也未重试此前受阻的 Rust incremental 清理。

完整原版客户端、世界、汇编 Vulkan 游戏渲染、多核/GPU/内存性能验收与完整玩家启动流程仍未完成。
不使用 PECA、Computer Use 或账号文件；玩家启动器仍保持仅启动流程，没有编译按钮。
