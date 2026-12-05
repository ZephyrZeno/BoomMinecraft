# Original RecordCodecBuilder Lambda batch

后续[Instance私有nest接线](CAPTURED_PRIVATE_NEST_LAMBDA.md)已形成458对象实际镜像，
越过本文CP31停点；本文保留456对象父阶段的实现与验证范围。

原 `RecordCodecBuilder` 的完整六个Lambda现场已接入实际汇编镜像。原版入口已越过
`of`／UID222738／CP33／row132624，下一停点为 `RecordCodecBuilder$Instance.ap2`／
UID222769／CP31／row132963。Main仍为110：已初始化、已调用、尚未返回；完整原版、
世界和客户端均未启动成功。

本阶段从[454对象父图](RECORD_BUILDER_LAMBDA_INTEGRATION.md)继续，核对原Class内
所有invokedynamic指令。六个现场CP33、40、43、66、67、97均符合现有静态引用规则，
没有已提供现场、延后现场或其他动态协议。对应原方法222752..222747已在父来源中选择，
故本阶段没有新增原Code、原类状态、原静态字段或native服务，也没有新增翻译规则。

| 原CP | 捕获参数 | 生成类 |
| --- | --- | --- |
| 33 | MapCodec | 112109 |
| 40 | Object | 112110 |
| 43 | 无 | 112111 |
| 66 | Object | 112112 |
| 67 | Lifecycle | 112113 |
| 97 | MapEncoder | 112114 |

六个类提供18个真实汇编方法537129..537146和五个引用字段195169..195173。
捕获字段位于各对象引用前缀，原私有静态实现继续使用原Java方法入口。
实际／规范Code与失败根模块配对汇编通过，独立Class解码逐条核对构造、捕获和原调用。
六个已实现工厂的旧缺失实现入口被撤销，其余诊断及原编号保持；没有将整个启动链的
剩余阻塞数记作零，也不据此声称六个SAM已在游戏中逐项执行。

十九角色运行时、成员、词法信息、调用签名、常量池、归档和StackWalker均按同代
命名空间重建。类型、方法、字段和运行时行容量为112115、537147、195174、106229。
旧普通类、隐藏类槽位、模板和原ID保持，旧过程源码保持；三个注册器的容量常量会改变
实际机器立即数，因此没有将这些旧指令记作逐字节保持。

六个失败根单元共48字节，经物理对象及全部别名核对后进入实际消费者。
完整根快照由59段扩至60段，选定目录为50段、50132个单元，Frame由1000字节扩至
1016字节；其他入口过程保持完整源码一致，并有可逆编辑记录。普通根29428个、UFST
28354行和84,267条原可见帧保持；十八条生成方法帧另按实际Trace投影。

456对象的完整LINK通过：替换45个、加入2个、保留409个父对象。47个改变对象与
三个保留观察依赖在最终PE中重新核对全部限定字节、重定位、初始BSS、栈展开和命名
依赖闭包；导出仍为65270个，无可写可执行节。原汇编运行时DLL保持原摘要，当前
170个元数据来源对象各自在实际图中恰好出现一次，常量池ROM另有只读来源。

严格原版入口复测自然退出86／kind45057，未超时。System三阶段完成，Main仍110，
清理标记7、native错误0、持有监视器0。报告未改写，Main没有被测试入口替换。
只读硬件观察确认原CP33工厂返回类型112109、payload8字节、引用前缀1的真实对象，
保存的引用与原始非空MapCodec参数相同，Context的kind和pending均为0。观察只改变
自有进程的硬件调试寄存器，没有写入Context、Java对象或代码；它不证明SAM执行。

来源测试在当前六现场和先前两现场批次上各通过五组检查、八个拒例，完整代码与根
模块重放一致。正式测试的缺失Code负例现在从有效当前选择中明确移除一个实现body，
不再假设父选择缺少实现。本批次所有目标本来就有资格，原假设会导致错误的测试失败。
当前与历史批次均验证缺失body被拒，来源和机器Code均未因此放宽。
本阶段共46组实际／规范汇编、92次汇编；没有新增JDK对照或游戏性能结论。

验证回执位于忽略目录 `.boom/record-codec-builder-cohort-v753-a`：

| 回执 | 范围 |
| --- | --- |
| `cohort-source-a.json`、`source-a/verification.json` | 整个原Class的动态现场、原目标资格和六个生成类 |
| `source-tests-a`、`source-regression-a` | 当前六现场及历史两现场的来源、Class、完整汇编和拒例 |
| `runtime-machine-a`、`components-machine-a`、`stackwalk-machine-a` | 同代运行时、成员、签名、归档及帧信息 |
| `code-machine-a`、`support-machine-a` | 十八个方法、物理六单元根及实际入口消费者 |
| `image-a/verification.json`、`PE-a/verification.json` | 完整链接、47个改变对象和三个保留依赖的实际机器核对 |
| `run-a/execution.json`、`run-a/strict-reports.json`、`capture-a/verification.json` | 实际原入口、资源清理及原MapCodec引用捕获 |
| `next-frontier-a.json`、`context-final/handoff.json`、`final-audit-a.json` | 新停点、当前逐角色来源与综合审计 |

旧原Code选择保持资格，其过期分派／诊断／UFST对象不再作为当前对象权威。
实际保留的原Code对象单独核对，当前分派来自运行时投影，诊断来自支持模块，UFST来自
耦合来源；新上下文保留这些边界。

下一步补齐 `RecordCodecBuilder$Instance.ap2` 的CP31及实际依赖，继续推进原Main。
完整世界、原版客户端到汇编Vulkan、启动器完整自动启动流程及游戏内多核／GPU／内存
优化仍未完成。本阶段未执行账号测试、创建世界或使用Computer Use。
