# BMH 整数参数：原始字节码到汇编映像

## 结论

Minecraft Java 版 1.21.1 启动中实际生成的 812 字节 `LambdaForm$BMH`
已通过自研后端翻译并完成整图接入。真实原版入口已定义并初始化 Class 116212。
这不是完整游戏启动：System 111 / Main 000，自然退出 70；
清理标志 7、原生错误 0，全部 14 个旧具名代理和原有 VM 报告检查保留。

## 实现

- 从完整原始 Object/int 数据流推导局部变量、调用和 GC 引用映射，不匹配固定 PC、
  指令序列、方法名或临时变量位置。域内可表达 Object/int 参数及 Object/int/void 结果。
- 保留 `reinvoke(Object,Object,int)V` 的 18 字节入口与 12 字节真实初始化 Code：
  cast 到原版 `BoundMethodHandle$Species_L`，读取原始 final 引用字段 `argL0`，
  cast 为 MethodHandle，再按原序调用 `invokeBasic(Object,int)V`。
- 字段声明、权限、布局与原始 FieldID 从当前来源索引和原版 Classfile 核对；
  没有把捕获的对象地址、字段内容或猜测的偏移写进运行时代码。
- int 值不作为引用根；参数低 32 位、调用中的实际类型向量、Object 参数和真正的 void
  分别验证。没有额外 MemberName 参数，也没有改写为 DMH/linkToSpecial。
- 原有自研后端已能发射这份代码，本轮没有修改 Rust/native；当前编译器仍与全部 447 项
  Rust/native 输入一致，汇编运行时 DLL 不变，没有 JVM/GraalVM 回退。
- 新增 8 份原始 typed MHSI 请求，全部携带 `[Object,int]` 用户类型及隐式 MH receiver。
  它们不是完整 BSGN key。既有 300 份 ABI1 key 和 1 个 ABI2 消费者全部保留并重新绑定当前域。
- BMH 的 Class 查询、隐藏帧、ClassData/失败根、反射成员及加载目录全部耦合；
  运行时元数据生产保持旧过程，耦合服务仅按声明更新容量/根边界，保留完整来源逆向核对。
  旧具名类身份及命名空间前缀保持不变。

长期工具：[数据流](../scripts/derived-lambdaform-bound-typed-source.py)、
[启动准备](../scripts/generated-bound-typed-prepare.py)、
[支持绑定](../scripts/derived-lambdaform-bound-typed-support-source.py)、
[运行时元数据](../scripts/derived-lambdaform-bound-typed-runtime-source.py)、
[完整映像集成](../scripts/derived-lambdaform-bound-typed-integration-source.py)。

## 验证范围

| 检查 | 结果 |
| --- | --- |
| 原始数据流 | 27 项，含整数临时变量和覆盖引用局部变量的合法变体 |
| 支持绑定拒绝 | 18 项，覆盖字段、int 类型向量、void、根映射、CP 和 Code |
| 受控汇编执行 | 520 项，含 int 边界值/高位毒化、真实类型向量、首错、初始化与 pending；不是原始 MH 堆/GC 或游戏成功 |
| 准备器 | 23 项结构和 10 项捕获/父映像绑定拒绝 |
| 集成 | 25 项，覆盖完整物理查询目录、隐藏帧、原始声明和 typed MHSI 字节 |
| 独立汇编 | 68 组 actual/canonical，136 次 ML64，另 1 份只读 COFF |
| 物理映像 | 875 个对象，69 个变更对象完整 COFF/PE 物化及重定位闭包 |
| 同一验证器的损坏视图 | 3 项：Code、Class Signature 行、raw int 类型向量；真实 EXE 未修改 |
| 原版入口 | 真实自然执行；独立首错进程观察新类已定义/初始化，不据此推断特定非 clinit 方法体完成 |

当前 116220 类型、549270 方法、196662 字段，
58 份模板、464 个隐藏槽、14 个具名类。
原版 Code 选择仍是 92506 个方法、45315 个类状态；本轮没有新增原版方法或原生实现。

## 下一真实边界与限制

下一份实际请求为 898 字节：`invoke(Ljava/lang/Object;Ljava/lang/Object;I)V；<clinit>()V`。
已与当前全部模板逐字节比较，匹配索引 `[]`。
捕获在已验证的 Context.kind 写入之后，不是 clean Context，不据此推断槽位耗尽。
该请求尚未接入本次交付。

本机证据在忽略目录 `.boom/bound-reinvoke-v901-a` 与
`.boom/bound-reinvoke-integration-v902-a`，不上传原版输入、测试输出或生成二进制。
开发宿主最初的描述符局部变量名冲突和一项截断负例修正保留失败记录；
修复后只续接未完成步骤，不重复已成功的 Code 发射、独立汇编或原生归一化调用。

本轮核对引用及哈希后共享 67 份重复 ASM 输入，路径与内容哈希保留，
独立对象文件不变，清理时观测可用空间增加约 0.961 GiB。
这不是游戏内存优化，没有删除源码、原版输入或存档，也未重试受阻的 incremental 清理。

完整原版客户端、世界、汇编 Vulkan 游戏渲染、多核/GPU/内存性能验收与完整玩家启动流程
仍未完成。不使用 PECA、Computer Use、账号文件或其他启动器；启动器仍只保留启动流程。
