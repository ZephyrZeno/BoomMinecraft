# MH 类型组合：Object 中间值与 int 参数

## 当前结论

原版 Minecraft Java 1.21.1 启动中生成的 898 字节 `LambdaForm$MH` 已通过自研后端
翻译并接入完整当前映像。真实原版入口定义并初始化了新增 Class 116220。
完整游戏仍未启动：System 111 / Main 000，自然退出 70，清理标志 7、原生错误 0。
全部 14 个旧具名代理和完整线程/GC/监视器/资源报告检查保留。

## 本次实现

- 复用上阶段的完整 Object/int 类型数据流，不新增固定 PC、操作码序列或临时变量模板。
  MH 保留原始 MH 类声明门禁，BMH 门禁保持原样，不靠混淆两类名称通过验证。
- 原始 `invoke(Object,Object,int)V` 保留 38 字节入口与 12 字节初始化 Code：
  从原版 Species_LL 读取 `argL1`，调用 `invokeBasic(Object)Object`，保留 Object 中间值；
  再读取 `argL0`，按原顺序调用 `invokeBasic(Object,int)V`。
- 两个 final 引用字段的声明、访问、FieldID、偏移及映射来自原版 Classfile 与当前来源索引。
  没有捕获 oop 常量、猜测字段偏移或替换原版 Java 方法体。
- Object 中间值仍是 GC 引用，int 参数及操作数不是引用；两份 CP 签名、位值截断、
  实际类型向量、每次调用的错误/pending 和真实 void 返回独立检查。
- 复用既有自研 Rust→汇编发射器、Context 保护、汇编 ClassData 初始化和受控原生测试器。
  当前 447 项 Rust/native 输入与编译器一致，本轮没有修改 Rust/native，也没有 JVM/GraalVM 回退。
- 新增 16 份 raw MHSI 请求：8 份 `[Object]→Object` 和 8 份 `[Object,int]→void`，
  每份保留隐式 MH receiver。不是完整 BSGN；原有 300 份 ABI1 key 与 1 个 ABI2 消费者全部保留并重绑定。
- 完整 Class 查询目录、隐藏帧、成员、根、加载目录和签名容量一起更新。
  元数据生产保留旧过程；容量/根消费边界按声明更新，并保留完整来源逆向核对。

长期工具：[来源与共享类型流](../scripts/derived-lambdaform-reference-typed-source.py)、
[启动准备](../scripts/generated-reference-typed-prepare.py)、
[支持绑定](../scripts/derived-lambdaform-reference-typed-support-source.py)、
[运行时元数据](../scripts/derived-lambdaform-reference-typed-runtime-source.py)、
[完整映像耦合](../scripts/derived-lambdaform-reference-typed-integration-source.py)。

## 验证与边界

| 检查 | 结果 |
| --- | --- |
| 数据流 | 26 项，含中间 Object、两份独立签名、int 临时变量及完整预约重放 |
| 支持绑定拒绝 | 18 项，覆盖字段、实际整数调用域、类型向量、void、Code 与引用根 |
| 受控汇编执行 | 584 项，独立重放原始指令，记录两次调用及每份类型向量；不是原始 MH 堆/GC 或游戏成功 |
| 准备器 | 23 项结构和 10 项当前观察/父映像绑定拒绝 |
| 完整集成 | 25 项，覆盖隐藏帧、五种完整物理查询目录和两份 raw 签名 |
| 独立汇编 | 68 组 actual/canonical，136 次 ML64，另 1 份只读 COFF |
| 当前实际映像 | 877 对象、69 个变更对象完整物化及重定位闭包 |
| 同一验证器的损坏视图 | 3 项：Code、Class Signature 行、实际 int 向量；真实 EXE 未修改 |
| 原版入口 | 真实自然运行；独立首错观察确认新隐藏类定义/初始化，不据此推断特定非 clinit 方法体完成 |

当前 116228 类型、549286 方法、196670 字段，
59 份隐藏模板、472 个槽、14 个具名类。
原版 Code 选择仍为 92506 个方法、45315 个类状态；本轮没有新增原版方法或原生实现。

## 下一真实边界与存储

下一处实际错误不再是隐藏 Classfile 请求。独立首错观察得到 Context
`kind=20 / PC=0 / UID=149226 / pending=0`，对应原版
`sun/text/resources/cldr/FormatData.<init>()V`，5 字节 Code 尚未被选择翻译。
从原版 Classfile 独立解析得到 `aload_0; invokespecial ListResourceBundle.<init>()V; return`。

完整保留对象的 COFF/PE 物化与重定位核对、实际 UID thunk 和停止写入位置一致：
`boom_m149226` 跳入 `boom_unselected_original_constructor_stop`。
该叶过程没有 unwind frame；依据公开符号范围和完整字节/重定位核对归因，
没有为了获得 frame 修改游戏代码或观察现场。该构造函数的 Java 方法体尚未执行。
没有把错误状态当成 clean Context，也没有进行不适用的隐藏类捕获或推断槽位耗尽。
下一步通过自研后端翻译这个原版构造函数，并核对父类构造调用闭包。

本机回执保留在忽略目录 `.boom/reference-typed-int-v903-a` 与
`.boom/reference-typed-int-integration-v904-a`。复用旧测试时，一项负例原先把 invoke 改成 invoke，
已改为真实不同名称并重跑；生产门禁未放宽，成功发射/汇编/归一化工作未重复。
不上传原版输入、运行输出或生成二进制。

67 份重复生成 ASM 输入经路径、哈希和引用核对后共享存储，全部路径与哈希保留，
独立对象文件不变；清理时观测可用空间增加约 0.962 GiB。这不是游戏内存优化。
源码、原版输入、存档和此前受阻的 incremental 目录未删除。

完整原版客户端、世界、汇编 Vulkan 游戏渲染、多核/GPU/内存性能验收和完整玩家启动流程
仍未完成。不使用 PECA、Computer Use、账号文件或其他启动器；玩家界面仍只有启动流程。
