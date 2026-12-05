# Original initializer Lambda assembly

原版 `axw.<clinit>()V` 的全部 40 个零捕获 Function 现场现有独立来源规则、
Class 生成、汇编后端和普通类元数据投影。生成的 120 个方法已实际汇编；
19 个运行时元数据单元完成 38 次实际／规范汇编和完整 COFF 比较。
后续[完整镜像接线](ORIGINAL_INITIALIZER_LAMBDA_INTEGRATION.md)已将这些产物与原版依赖组合进
445 对象镜像，完成实际 PE、严格入口和 CP1407 工厂返回值观测。

组件阶段的父镜像为 439 对象：Main 已初始化并进入方法体，
随后停在原始 `axw.<clinit>` 的 BCI26／CP1407／诊断 row2391。
该停点已在后续接线中越过，新的实际停点是原 `ListCodec.toString()`／row64344。
完整客户端、世界及游戏性能验收仍未完成。

完整来源发现由 `scripts/normal-lambda-initializer-source.py` 提供。
它扫描真实方法的全部字节码，不捕获错误后跳过不支持的 Lambda。
原 Class、Code、CP、bootstrap、方法声明、加载器、模块和访问资格保持来源记录。
既有规则继续使用原实现，新规则分别记录自己的身份：

| 规则 | 当前现场数 | 调用语义 |
| --- | ---: | --- |
| 原静态引用规则 | 32 | 调用原静态 Java 方法 |
| 原公开跨来源静态规则 | 2 | 保留原模块可读性、导出和加载器约束 |
| 原公开实例引用规则 | 1 | 当前目标为原始 final Pattern 类的普通方法 |
| 新公开引用参数构造器规则 | 2 | 分配真实目标布局，再调用原始 void 构造器 |
| 新精确标量适配规则 | 2 | 原 Byte／Integer 拆箱，原静态实现，按需原 Integer 装箱 |
| 新私有 nest 实例规则 | 1 | 验证原 NestHost／NestMembers 双向关系，调用不可覆盖的私有原入口 |

构造器的调用记录明确区分 `new`、`invokespecial` 和返回的新对象。
私有 nest 调用保留原 REF5 与真实 `invokevirtual` 字节码，不伪造公开访问、
覆盖分派或 raw NestHost 属性。所有字段和捕获均为空；原私有访问的实际
NESTMATE／STRONG 元数据仍需在后续完整接线中与 JDK 工厂来源一起核对。

`scripts/normal-lambda-initializer-runtime-source.py` 为这些 Class 生成普通记录，
并通过显式局部回调复用原记录、命名空间、失败根区和十九角色投影函数。
原函数和旧模块全局状态不变，每个投影保留完整源码还原证明。
候选类型范围为 `[112065,112105)`，方法范围为 `[536997,537117)`；
字段容量保持 195167。全部既有普通类、200 个隐藏类槽位及 25 个模板保留。
新增的 40 单元失败根区已核对实际 COFF 和别名；后续接线已将其登记进第 57 段完整根快照。

`scripts/normal-lambda-initializer-assembly.py` 从真实生成 Class 读取指令，
将加载、检查转换、分配、dup、普通调用和引用返回降为 x64 汇编。
操作数栈使用当前 352 字节 Frame 的独立 `[rsp+192,rsp+256)` 区域，
与 argv、Trace、结果和转换暂存区分开；这批程序最多使用三个单元。
新对象跨 void 构造器调用保存在操作数栈内，返回值来自该对象，不能使用构造器 RAX。
实例直接调用只接受原 private、final 方法或 final 类；可覆盖目标需要完整分派来源，
不能用一个已知接收者冒充完整分派表。

受控机器码测试发现旧模板只检查部分辅助函数的返回值，会漏掉伴随非零结果的
Context 错误。当前后端为 Trace 进入、对象分配和对象检查补齐 kind 与 64 位 pending
检查，并为其他 kind 边界补齐 pending 检查。原构造器、工厂和数据补集除这些显式
保护外保持；操作数处理、保护修改和整个旧模板均有独立还原检查。
已有 pending 的未进入调用不改变 Context，不进入或离开 Trace。

验证分为三个范围，不能相互替代：

| 验证 | 实际结果 | 范围 |
| --- | --- | --- |
| `tests/normal_lambda_initializer_source.py` | 6 组检查、10 个拒例 | 全方法发现、Class 字节、访问及来源 |
| `tests/java/InitializerLambdaReference.java` | 40 个工厂、240 项检查 | 开发 JVM 中的隐藏类、真实 JOML 构造、拆装箱及错误行为；不是游戏宿主 |
| `tests/normal_lambda_initializer_assembly.py` | 40 个现场、11 个拒例 | 完整命名空间重放、原目标 Code 选择、Class 语义、汇编还原及实际构建输入 |
| `tests/normal_lambda_initializer_native.py` | 508 项通过 | 原样链接生成对象与根区对象，在受控汇编辅助函数及 Java 目标夹具中执行真实机器码 |
| 元数据投影及构建 | 19 单元、38 次汇编，完整 COFF 比较通过 | 组件来源证据；完整图的后续物理接线与执行另见集成记录 |

原生测试覆盖全部工厂和 SAM、连续工厂分配、构造器参数顺序、跨 void 调用保留新对象、
Byte 符号与 Integer 宽度适配、NULL 实例接收者、未进入 pending，以及多个辅助调用的
错误／pending 传播和 Trace 深度恢复。同一最终测试脚本能在旧对象上重现
`helper_Context_1446_1_9` 失败，在修订对象上通过全部 508 项。
夹具中的堆、类型、Trace 和 Java 被调用方明确为受控替身；这不证明原版实现已实际执行，
不证明真实 GC、类型服务或完整游戏启动，也不会接入交付游戏图。

原始实现依赖另已选择 71 个 Java 方法、189 个编译器过程与 17 个类状态，
并汇编其原始代码。它们包含九个静态引用字段、60 个静态标量字段及 30 个新诊断前沿。
这些数字描述组件阶段的依赖。后续接线还按真实 `new` 指令补入两个分配目标类状态，
并组合成员／签名、常量池、归档、堆栈帧、GC 根消费者及完整 PE；
最终为 19 个原类状态、191 个编译器过程及 71 个静态字段。
十九单元组件回执本身不能代替这项组合及实际执行证据。

所有规则仍绑定固定的原始 Class、Code、加载器、模块、声明和命名空间。
Class 变换、加载器替换、访问或 final 性质变化必须使来源／代码缓存失效；
不能把原版 final／private 结论带入未经验证的模组版本。
当前只使用非移动、显式静止点回收的既有堆契约，不宣称活动 Frame 自动或并发回收。

本机回执位于忽略目录 `.boom/axw-initializer-lambda-v746-a`。
`source-a` 保留 Class、身份和最初汇编候选；后续修订的汇编权威为 `code-source-b`
和 `code-machine-b`，不能把旧 `code-machine-a` 当作已修复版本。
最终测试为 `source-tests-b`、`assembly-tests-a`、`native-tests-c`；
`native-tests-a3` 是同一测试脚本针对旧机器码的预期失败回执。
`runtime-source-a`／`runtime-machine-a` 为元数据组件证据。

开发复跑示例只读取本项目锁定输入和忽略产物，不需要登录会话：

```text
D:\Dev\Python312\python.exe -B -I tests/normal_lambda_initializer_source.py --source .boom/axw-initializer-lambda-v746-a/initializer-source-d/verification.json --reference .boom/axw-initializer-lambda-v746-a/JVM-reference-c/execution.json --output .boom/axw-initializer-lambda-v746-a/source-tests-rerun
D:\Dev\Python312\python.exe -B -I tests/normal_lambda_initializer_assembly.py --source .boom/axw-initializer-lambda-v746-a/source-a/verification.json --assembly .boom/axw-initializer-lambda-v746-a/code-source-b/verification.json --compiled .boom/axw-initializer-lambda-v746-a/code-machine-b/verification.json --output .boom/axw-initializer-lambda-v746-a/assembly-tests-rerun
D:\Dev\Python312\python.exe -B -I tests/normal_lambda_initializer_native.py --source .boom/axw-initializer-lambda-v746-a/source-a/verification.json --compiled .boom/axw-initializer-lambda-v746-a/code-machine-b/verification.json --output .boom/axw-initializer-lambda-v746-a/native-tests-rerun
```

启动器界面及完整启动流程未在本轮修改。图形交付路线仍为自研汇编 Vulkan，
游戏运行时和游戏侧优化继续使用汇编；本轮没有 Computer Use、JVM 回退或账号读取。
