# 原版归档类的汇编加载接线

原 `ClassLoader.findLoadedClass0` 现在可以在内部查询没有记录时，对明确具备来源资格的
原版类执行真实归档加载。它不以 Class mirror、元数据或 `<clinit>` 状态代替定义，
也不把未提供的查询改成健康空结果。当前配置固定原版输入、加载器、模块和 epoch，
不包含类变换或任意动态 Class 输入。

## 实际执行路径

原 Java `findLoadedClass` 包装方法和 native facade 保留。标量适配仍完整读取 String、
归一化并比较全部 UTF16，以及验证真实内建加载器。新的内部 probe 与原 Core 使用同一
共享 SRW 锁及 heap/cookie/epoch；它的空结果只表示表中没有记录，不授予 Java 负查询。
旧 Core 的 coverage 和 `find` 契约保持不变。

来源合格的归档条目随后执行：

1. 按实际请求的定义加载器和 NameID 选择唯一原 Class，取得其原直接父／接口依赖。
   递归实际获取依赖；Object 使用独立的可信引导定义操作。真实跨加载器层次请求在
   定义成功后发布发起加载记录，不能从 parent 元数据推导已经加载。
2. 使用启动阶段原 Java factory 创建并保留的 URL、CodeSource、PD 和实际 AppLoader。
   原 JAR、完整 Manifest、签名状态、版本覆盖及原 Code／布局分别进入来源资格。
3. 分配真实 byte[]、ByteArrayInputStream 和 Manifest，以原 Java 构造器解析完整
   `META-INF/MANIFEST.MF`。不在宿主填充 Java 属性，不以空 Manifest 丢弃包版本／厂商。
4. 调用原 AppClassLoader 的包定义／检查桥，再调用原 SecureClassLoader 的 byte[]
   定义方法，经 preDefine、汇编 native41575、原 Class 保留和严格提交、postDefine 返回。
5. 重新查询实际 Core，只有同一规范 Class 已真实登记才返回。未知资格继续显式20，
   原始错误及完整 pending 保留。

归档协调代码全部为 x64 汇编。Java 回调期间不持有 SRW 锁。新增128个八槽根帧，
合计1024个实际根槽，接入原 VM 的第49段根快照。每次分配后先入根再调用 Java，
退出逐槽清除；同线程递归／再入有独立帧。当前归档操作串行归单一 OS 线程所有，
跨线程竞争暂明确20，未声称完成并发类加载或自动 GC／safepoint。

接口的来源投影区分两种父视图：原 JCLS 的反射父项为空，Classfile／TYPE／MHRM 的
内部父项是 Object。接口不需要自己的可分配实例 RTYP；它的真实 Object 获取仍保留
在定义依赖中，再加直接父接口。这个区别遵守
[JVMS21 5.3.5 的派生规则](https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-5.html#jvms-5.3.5)，
不能以 Book 中存在 Object 代替实际加载成功。普通类继续要求实际 RTYP 和完整父表。

## 原版入口验证

新的403对象镜像保留原版 Main 调用，替换两个原对象、新增14个对象，直接保留387个。
16个新增／替换对象的完整字节、重定位、BSS、权限及 unwind 与实际 PE 核对，
保留对象继承来源准入并核对实际命名目标。运行时 DLL 仍为原 v143 汇编运行时。

最初的四类定义表／三类 App 归档表已通过实际原版入口和只读硬件观测：请求为
AppLoader2、JsonConfigurationFactory NameID44338；Object 与三个 App 类的定义状态
都到达 committed，实际 E1 表项和 Object 的 App E2 正确，归档完成计数为3，
1024根槽全部清空。没有改动游戏代码、Java 字段或 Context 来形成这一结果。

下一次真实查询是 PropertiesConfigurationFactory51228／NameID44431。首次20的写点
由实际 COFF、指令和源代码精确定位为归档资格未命中；保留的 Context UID 是较早的
Java 调用坐标，未当作调用栈证据。监视器在报告快照时持有1个，独立中止记录证明
随后释放1个、剩余0；原 Context20未改。System三阶段、Signal、Reference、Wait、
Parker、jimage／native memory owner、PD gate 的独立报告检查通过。

## 按继承关系批量扩容

`scripts/class-archive-family-source.py` 按原基类和同一原 JAR 选择整个继承家族，
补齐直接父／接口闭包并批量核对 TYPE、JCLS、MHRM、PD 及原 Class 字节。
当前 ConfigurationFactory 家族一次新增 Factory、Properties、Xml、Yaml 四类，
得到 Book8、Definition8、App archive7；51个 Java Code 方法与原 SourceV 和实际
保留代码闭合。工具不按某个失败类名添加运行时分支。

旧 matcher、定义 service/native、Manifest factory、归档引擎和入口代码均复用。
只重新组装两份数据，共四次 ML，再链接新的403对象镜像。实际观察确认 Json、
Properties、XML、Yaml 等六项 App 定义已完成；下一请求推进到 Pattern converter
Black，原代码未被按类名打补丁。

后续 `--all-admissible-in-origin` 对同一原 JAR 的1203个 Class 逐一筛选，再传播依赖
排除。最终准入393个 App 类，加 Object 得到394项定义，含21接口和2735个原 Java
Code 方法；其余810项明确排除，包含缺 SourceV／代码、跨域或不支持的 bootstrap
依赖以及无可用类型。来源资格不等于全部已经加载或执行。

两份数据首次 ML 暴露了两个过长的 DWORD 声明。修复仅分行，完整逆变换恢复旧两份
ASM，全 DWORD 顺序／宽度／符号偏移保持；同时修正接口通用分支的版本覆盖检查。
旧八类模式仍逐字节生成原两份数据。修复后四次 ML、一个403对象 LINK、16个新增／
替换对象的完整 PE 核对及真实原版入口运行通过输入一致性检查。运行仍显式退出70，
Main 初始化／调用／返回为000；System、后台线程、监视器最终归零、jimage／内存／
PD gate 清理检查通过。未把这次部分运行记作完整游戏或服务端帮助成功。

此前一次只读首次错误观察进一步确认归档完成了12项 App 定义，Black 转换器及其
PatternConverter 接口链都已实际提交，根槽占用为0。当时真实停点是
ClassNamePatternConverter51574／NameID44754：它的必需接口 LocationAware51290
不在所钉的原 SourceV Class 选集中，因此资格排除向依赖方传播。
该接口只有 `public abstract requiresLocation()Z`，原 Class 没有 Code；此处需要的是
通用 Class／abstract 声明选择准入，不能描述为缺少一个 Native 或方法机器实现，
也不能跳过接口或把它当作合法不存在。该选择缺口由下节的通用声明选集补齐。

| 忽略的此前验证记录 | SHA256 |
| --- | --- |
| `.boom/class-archive-family-v720-a/source-c/verification.json` | `68c9579e3289073861a4cfd650eccd891088f40ec0b7b2e296cdb1c81323a295` |
| `.boom/class-shared-archive-v718-a/family-data-c/verification.json` | `bf1195fc4eba247110fa8fef497b43d398e438cfe300b64375641717c3b14c5d` |
| `.boom/class-shared-archive-v718-a/image-c/verification.json` | `d7bec34d4eed8f68a7789cdf8a55f02a7059c60705a879d67d44eb3b257722d5` |
| `.boom/class-shared-archive-v718-a/PE-c/verification.json` | `8f49173101fd83eb59c42f38afa223d4465cad425cc0f1a9d3b2df75cb25c1c5` |
| `.boom/class-shared-archive-v718-a/run-c/execution.json` | `2e2c8bc8b9cb0ad2d1433ddbdefbe85a22954c7158991817e8623f4dbc0bd0a5` |
| `.boom/class-shared-archive-v718-a/run-c/strict-reports.json` | `c92439108e1db688247f5f9b4a3ad93e89198cc41c6d3f259ac450f3612bd05a` |

## 无 Code 接口声明准入与实际推进

`scripts/class-declaration-source.py` 提供独立的原抽象接口声明选集，保持原 executable
SourceV 不变。它从原 JAR 和真实 compiler shard 读取完整 Class／全部方法，只接纳
所有方法均为 abstract、非 native、没有 Code 的接口。任何含 Code 或 native 的类
不能通过该补充选集；有 Code 的方法仍逐个要求原选集和实际保留的完整 entry／body。

补充选集重新读取当前 TYPE、JCLS、MHRM 和 NMTH，核对原 Class 摘要、全部 UID、
修饰符、参数／返回／异常 TYPE、unavailable 标志及 backend0。消费时再次从这些
真实输入重投影，完整比较全部记录；修改缓存记录后重算摘要仍会被拒绝。
接口反射父类仍为 FFFFFFFF，原 Classfile／TYPE／MHRM 的 Object 依赖单独保留。
字段与 ConstantValue 仅核来源清单，不据此授予初始化或加载状态。

最终174个接口、377个抽象声明通过。10项来源测试与独立审查通过，包含含 Code 的
原接口、受控 native 声明、错误签名、非零 backend、错误 epoch 和缓存记录篡改。
同 JAR 的1203个候选中，批选准入764 App，加 Object 得到765项定义；4716个原 Java
Code 与实际保留来源闭合，439个候选明确排除。资格数量不等于已执行数量。

只扩展 definition-data 和 archive-data 两个数据单元，完成四次 ML、一次403对象
LINK 和16个新增／替换对象的完整 COFF→PE 核对。既有 matcher、definition service、
native facade、Manifest factory、归档引擎、运行时 DLL 和原 Main 调用均保留。
Java ID、49段根快照、1024个归档根槽及初始空定义状态保持。

新原版入口运行自然退出70／kind20，没有超时。Main 初始化、调用、返回仍为000。
独立报告核对 System、Signal、Reference、Wait、Parker、jimage、native memory 和
PD gate；监视器报告快照仍为1，独立 abort 记录证明随后释放1、最终0，原错误保持。

同镜像的只读硬件写观察确认：LocationAware51290 和 ClassNamePatternConverter51574
均已实际 committed，表项分别为 CID+1，规范 Class mirror 与定义记录一致；Object
在 App 的发起加载记录正确。归档状态中的 completed-definitions 计数为95，1024根槽
占用为0。观察只改变自有调试槽，不写游戏代码、Java 字段或 Context。

首次20现在来自真实 AppLoader2 对
`org.apache.logging.log4j.core.layout.CsvLogEventLayout` 的查询，CID51384／NameID44567。
批选诊断提到 UID506233；进一步核对表明该桥接方法已在原方法选集中，所属 Class
却不在原类选集中，其余方法还依赖锁定输入未提供的 Commons CSV 类型。
这仍是完整类的代码／依赖资格缺口，不能只补桥接方法就准入整个类。后续需保留原版
按需解析与链接错误的语义。Context 保留的 UID67882／PC17、最终报告的 UID507885／PC0 均不是该查询的
来源证据；实际请求来自有来源核对的三个 FRAME、原 String 和 Core 表项。

| 忽略的本轮验证记录 | SHA256 |
| --- | --- |
| `.boom/class-declaration-admission-v721-a/source-e/verification.json` | `81f2f3586b8ea6bca5700b4b867d4aaf1caee7fb5f59ae633541344570727861` |
| `.boom/class-archive-family-v721-a/source-b/verification.json` | `ddee51ff65f3d11dad61178654cc098edd76126c1abe1d27dbb39db661a50f06` |
| `.boom/class-shared-archive-v718-a/image-d/verification.json` | `385ad3239ab5772b556409634c7d0083d430cabf273a1c6009a06b21ea3fa6a1` |
| `.boom/class-shared-archive-v718-a/PE-d/verification.json` | `b996e2e10c899ad561cf82519398b2c36a9e6a3dcda32deed31b14201318a6a4` |
| `.boom/class-shared-archive-v718-a/run-d/execution.json` | `5005ebde024627564a6362aa1d41932fa0a231c2b6a369b2b22cb3ac52c6be3e` |
| `.boom/class-shared-archive-v718-a/run-d/strict-reports.json` | `02380ae87eda86201f024bc07b85ed0f15da1c2964c51959bdf06e20c862be34` |
| `.boom/class-shared-archive-observe-v721-a/capture-d/observation/first-target-kind.json` | `990486467dc4877c9dc91cb42b10632de2ee31411ac6dd96215fafb388191101` |

后续的[类结构与按需链接修正](DEFERRED_CLASS_LINKING.md)已实际越过上述CSV停点。
新结构选集保留未解析签名，加载准入扩为936 App＋Object；4716原Code资格保持，另499个
Code明确未准入，不将定义成功当作它们可执行。两份数据的4ML、403对象LINK、16个对象
的完整PE和原版入口复测通过；只读观察确认CSV类及父类均提交、112项App定义完成、
1024根槽为0。下一真实请求是DeleteAction50925，它的层次需要尚未支持获取的
bootstrap Runnable4640。Main仍000，没有新增完整客户端或游戏成功结论。

随后[JDK引导接口定义](BOOTSTRAP_INTERFACE_DEFINITION.md)通过真实VM事务接通Runnable，
保留旧Object入口和完整代码。新Book1046含1032 App、13接口及Object；实际观测127项App
定义完成，下一请求CompositeFilter51249需要尚未准入的Iterable4560。Main仍000。

后续独立policy3结构profile保留带Code接口的原方法信息，不授执行/初始化资格，实际
接通Iterable和CompositeFilter。最新1061定义项含1042 App、18引导接口及Object；
原版入口观测153项App定义完成、根槽0，下一请求LegacyXMLLayout26625来自另一个
原版JAR，需要其独立来源/Manifest/保护域接线。严格清理仍通过，Main仍000。

最新[多 JAR 来源扩展](MULTI_ORIGIN_CLASS_ARCHIVE.md)已接通 Mojang logging 的真实
Manifest、CodeSource 与 PD46，旧 Core/PD51 保持。Book 为1071项、含1052 App；
两份数据的4ML、403对象LINK和16对象完整PE核对通过。原版入口自然退出86/kind45057；
只读观察确认 LegacyXMLLayout 已提交，归档完成计数282、根槽0。严格资源报告通过，
这次诊断路径未调用 fatal abort；下一方法诊断仍需补齐，Main仍000。

所有 coverage 仍为 `[0,0,0]`。NameIDFFFFFFFF 混合了真正不存在与当前未提供的原类，
不能直接作为健康负查询。已知但未取得归档资格的类、自定义加载器、变换、类卸载、
并发等待和完整 VM 解析仍需继续补齐。这里不包含 Vulkan／客户端窗口、世界或性能
成功结论，完整原版启动尚未完成。

正式来源工具为 `class-loading-probe-source.py`、`class-archive-manifest-source.py`、
`class-shared-archive-source.py`、`class-archive-family-source.py`、`class-declaration-source.py`；运行时代码为
`native/providers/class_archive_manifest.asm.inc` 和 `class_shared_archive.asm.inc`。
开发命令与所有原版／机器产物留在忽略的 `.boom`，玩家启动器仍只有启动入口。
