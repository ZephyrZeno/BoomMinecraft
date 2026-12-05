# Original record-builder Lambda integration

后续[原RecordCodecBuilder完整批次](ORIGINAL_RECORD_CODEC_BUILDER.md)已形成456对象实际
镜像，越过本文CP33停点；本文保留454对象父阶段的实现和验证范围。

原 `axw.d` 的三个 Lambda 和四个原版依赖方法已接入实际汇编镜像。原版入口运行已越过
CP1288／row132816，下一停点为 `RecordCodecBuilder.of`／UID222738／CP33／row132624。
Main 标记仍为110：已初始化、已调用、尚未返回。完整原版、世界和客户端均未启动成功。

本阶段以450对象的[私有接口镜像](PRIVATE_INTERFACE_LAMBDA.md)为实际父图，接入
[精确构造拆箱后端](UNBOXING_CONSTRUCTOR_LAMBDA.md)已验证的组件。三个零捕获类
112106..112108、九个生成方法537120..537128与四个原方法184384、184385、511324、
511325保持真实来源。四个原方法提供11个编译器汇编过程；Float.floatValue沿用父图
已有的原Code。原业务逻辑、拆箱调用和JOML构造器未被测试替身取代。

原分派表按完整接收者集合生成，三个现场、三个表和六份只读分派数据片段均进入镜像。
三个尚未选入Code的表目标继续指向已有的真实缺失实现诊断，未裁剪接收者，也未用返回
默认值绕过调用。本批次没有新增协议诊断或未选入Code诊断；这不代表剩余启动阻塞数为零。
仅撤销三个已由实际汇编工厂实现的旧诊断入口，原133047条诊断记录保持原编号。

普通生成类与原Code增量共用 `selected-dispatch`。本阶段先明确组合两个来源的修改，
再汇编这个唯一最终对象；没有将其中一个候选直接覆盖另一个。没有新增原类状态、原静态
字段、native服务、字符串拼接或异常表。原静态根仍为29428个、UFST仍有28354行。

元数据、签名、成员、常量池、四份归档数据与StackWalker使用同代命名空间。
类型、方法、字段和运行时行容量分别为112109、537129、195169、106223；原隐藏类槽位、
模板和旧普通类身份保持。四个原方法的可见帧追加至84,267条，九个生成方法另有真实隐藏
帧信息。声明成员、NMTH／MHCT槽位和调用签名通过各自的来源生产者重放。

三个失败根单元共24字节，经物理对象和全部别名核对后追加到实际消费者。
完整根快照由58段扩至59段；选定目录为49段、50126个单元。快照Frame由984字节扩至
1000字节，原入口其他过程保持逐字节一致，并有完整源码逆变换记录。

454对象的完整LINK通过：替换46个、加入4个、保留404个父对象。50个改变对象和三个
保留观察依赖在最终PE中全部重新核对，涵盖源码限定字节、重定位、初始BSS、栈展开和
命名依赖闭包。65270个导出保持，未产生可写可执行节；原汇编运行时DLL保持原摘要。
当前168个元数据来源对象均在实际图中恰好出现一次，常量池ROM另有只读对象来源。

严格原版入口复测自然退出86／kind45057，未超时。System三阶段已完成，Main仍110；
资源清理标记为7、native错误为0、持有监视器为0。没有修改原报告或替换Main。
只读硬件断点另确认原CP1288工厂实际返回类型112106的零字段闭包，Context的kind与
pending均为0。观察只改变自有进程的硬件调试寄存器，不写入Context、Java对象或代码。
该观察不证明三个工厂都已执行，也不证明新构造器SAM在游戏中已执行。

本阶段重新核对组件阶段五组来源／14拒例、59项原生夹具和13项开发JDK对照的回执与
输入摘要；这些测试的实际范围仍见[后端文档](UNBOXING_CONSTRUCTOR_LAMBDA.md)。
本阶段新增完整分派数据的四组检查和八个拒例，另完成28组实际／规范汇编、56次汇编。
复用的组件Code和运行时对象保持其原有资格，未将旧测试改记为本轮重新执行。

本地验证回执位于忽略目录 `.boom/record-builder-integration-v752-a`：

| 回执 | 实际范围 |
| --- | --- |
| `original-components-machine-a/verification.json` | 共用分派对象的组合、三个工厂诊断撤销、完整旧来源保留 |
| `dispatch-source-a`、`dispatch-tests-a`、`data-machine-a` | 完整原分派表、拒例和只读数据机器对象 |
| `support-source-a`、`support-machine-a` | 物理三单元根、实际入口快照与完整源码逆变换 |
| `components-machine-a`、`stackwalk-machine-a`、`frame-machine-a` | 同代配套元数据、隐藏帧和四个原帧 |
| `image-a/verification.json`、`PE-a/verification.json` | 完整链接、50个改变对象和三个保留依赖的机器核对 |
| `run-a/execution.json`、`run-a/strict-reports.json` | 本镜像原版入口的真实运行和严格资源检查 |
| `factory-observation-a/verification.json` | 原CP1288零捕获工厂的实际返回观察 |
| `next-frontier-a.json`、`context-final/handoff.json`、`final-audit-a.json` | 新停点、当前有效来源和综合审计 |

下一步补齐 `RecordCodecBuilder.of` 的CP33及其真实依赖，再推进原Main与隔离世界启动。
原版客户端到汇编Vulkan的接线、启动器完整自动启动流程和游戏内多核／GPU／内存优化
继续保持未完成。本阶段没有执行账号测试、创建世界或使用Computer Use，没有新增
游戏帧率或多核收益结论。
