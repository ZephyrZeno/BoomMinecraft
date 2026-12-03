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

最新一次只读首次错误观察进一步确认归档完成了12项 App 定义，Black 转换器及其
PatternConverter 接口链都已实际提交，根槽占用为0。当前真实停点是
ClassNamePatternConverter51574／NameID44754：它的必需接口 LocationAware51290
不在所钉的原 SourceV Class 选集中，因此资格排除向依赖方传播。
该接口只有 `public abstract requiresLocation()Z`，原 Class 没有 Code；此处需要的是
通用 Class／abstract 声明选择准入，不能描述为缺少一个 Native 或方法机器实现，
也不能跳过接口或把它当作合法不存在。下一步继续从这一真实选择缺口推进。

| 忽略的最新验证记录 | SHA256 |
| --- | --- |
| `.boom/class-archive-family-v720-a/source-c/verification.json` | `68c9579e3289073861a4cfd650eccd891088f40ec0b7b2e296cdb1c81323a295` |
| `.boom/class-shared-archive-v718-a/family-data-c/verification.json` | `bf1195fc4eba247110fa8fef497b43d398e438cfe300b64375641717c3b14c5d` |
| `.boom/class-shared-archive-v718-a/image-c/verification.json` | `d7bec34d4eed8f68a7789cdf8a55f02a7059c60705a879d67d44eb3b257722d5` |
| `.boom/class-shared-archive-v718-a/PE-c/verification.json` | `8f49173101fd83eb59c42f38afa223d4465cad425cc0f1a9d3b2df75cb25c1c5` |
| `.boom/class-shared-archive-v718-a/run-c/execution.json` | `2e2c8bc8b9cb0ad2d1433ddbdefbe85a22954c7158991817e8623f4dbc0bd0a5` |
| `.boom/class-shared-archive-v718-a/run-c/strict-reports.json` | `c92439108e1db688247f5f9b4a3ad93e89198cc41c6d3f259ac450f3612bd05a` |

所有 coverage 仍为 `[0,0,0]`。NameIDFFFFFFFF 混合了真正不存在与当前未提供的原类，
不能直接作为健康负查询。已知但未取得归档资格的类、自定义加载器、变换、类卸载、
并发等待和完整 VM 解析仍需继续补齐。这里不包含 Vulkan／客户端窗口、世界或性能
成功结论，完整原版启动尚未完成。

正式来源工具为 `class-loading-probe-source.py`、`class-archive-manifest-source.py`、
`class-shared-archive-source.py`、`class-archive-family-source.py`；运行时代码为
`native/providers/class_archive_manifest.asm.inc` 和 `class_shared_archive.asm.inc`。
开发命令与所有原版／机器产物留在忽略的 `.boom`，玩家启动器仍只有启动入口。
