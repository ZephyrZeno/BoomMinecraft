# 平台运行时模块类：来源闭包与定义边界

## 后续推进（v911）

基础区域方法已批量接入，中文与基础 FormatData 均已在原始调用链中正常返回。
当前实际图为 881 对象，下一边界转入 Required 注解的动态代理类。
详见[原始区域方法批次、真实返回和下一边界](CORE_RESOURCE_BODY_BATCH.md)。以下保留各阶段证据范围。

## 当前结论（v910，中文资源类与原始方法）

原始 `FormatData_zh.getContents()[[Ljava/lang/Object;` 的 17549 字节 Code 已通过当前自研后端
双路重翻译、原始 Class/Code/PC 资格核对和两次独立汇编，完成真实映像接入。
独立首错进程确认以下三类均已提交规范 Class、E1 和 CID+1 字典记录，并完成初始化：

| Class | 原始类型 | 定义来源 |
| --- | --- | --- |
| 6564 | `java/util/ResourceBundle` | bootstrap / java.base，policy5 |
| 6514 | `java/util/ListResourceBundle` | bootstrap / java.base，policy5 |
| 19825 | `sun/text/resources/cldr/ext/FormatData_zh` | platform / jdk.localedata，policy1 |

当前实际图为 880 个对象，定义/字节目录为 1099 行，有限 JRT 目录为两个原始平台类。
10 个变更对象完成完整 COFF/PE、命名重定位、初始零状态和数据模型核对；六个实际 epoch
消费者的 13 处值全部重绑定。名义 ID、原始类状态和静态根容量未增加，汇编 DLL 未修改。
387 个既有 Java 符号对象保持原字节，另一个诊断对象只退休 `boom_m171932`；
新增方法来自本轮真实编译，不将保留对象重新归功于新编译工具。

14 个既有具名代理和完整引用/线程/监视器/资源报告回归通过。
自然运行以诊断退出码 86 结束，清理标志 7、native error 0，System 111 / Main 000。
**新中文方法体仅证明已翻译、汇编和接入，尚不声称已进入执行；完整游戏和世界未启动。**

## 通用来源工具与下一实际边界（v910）

- [普通方法就绪工具](../scripts/original-method-readiness-source.py)核对独立来源中的完整
  Class/Code 身份、当前类状态选择和 entry/body 源码哈希；支持批次，只提升已有普通方法行。
  构造函数、类初始化器、native、抽象方法、缺失过程及越界身份不由此获得执行资格。
  完整逆变换保留旧导入前缀和所有其他行，实际 COFF/PE 仍单独验证。
- [字段布局来源工具](../scripts/original-instance-field-layout-source.py)按原始 owner、声明槽、
  名称、描述符及访问标志逐字段建立完整双射。`ResourceBundle` 的槽顺序为声明
  `4,5,6,7,8,9`、引用优先存储 `4,5,6,8,9,7`；二者顺序不同但身份必须完整一致。
  工具不重排实际布局、不改偏移，也不容许遗漏、重复、静态字段混入或更换所有者。
  两个既有结构资格器仅通过精确、可逆的来源投影扩展，历史规则与既有证据保持。
- 两项新工具共 17 个单元测试通过；连同既有来源回归和 34 项资源构造案例，共 125 项。
  前一阶段的 12 项 VM 服务用例仍是其原阶段证据，不冒充本轮重新执行。

下一独立首错是 `boom_diagnostic_stop` 的叶过程写入，不借邻近符号假定展开帧。
实际 Row48 为诊断 54054、类别 1、Class16720、UID149227；原始 Class 与 Code 摘要重新核对后，
目标是 bootstrap 的 `sun/text/resources/cldr/FormatData.getContents`，17530 字节 Code 尚未选中。
Context 中 UID64989/PC9 是已选中的调用者，不是缺失实现。后续按原始区域方法来源继续批量补齐，
不手写空数组、Java 方法替身或固定 UID/PC 运行时特判。

本轮回执保存在忽略的 `.boom/formatdata-resource-code-v910-a`；不提交生成物或临时脚本。

## 历史结论（v909，整图与真实 VM）

已实现平台 JRT 类的独立来源核对和定义目录生成工具。
`LocaleDataProvider` 及三个原始依赖完成两次独立来源重放，候选字节目录由 1092 增至 1096 行。
独立汇编入口已完成 879 对象整图接入，8 个变更对象的完整 COFF/PE 与命名重定位闭包核对通过。
真实原版入口已提交并初始化 `LocaleDataProvider`；三个新增依赖也完成真实 E1 提交。
12 个真实 VM 正负例通过，其中 3 次返回规范 Class，其余保持明确失败或原有错误。
System 111 / Main 000，14 个既有具名代理和完整 VM 报告回归通过；**完整游戏和世界尚未启动。**

## 历史接入与当时停止点（v909）

- 共享归档未命中后实际进入新汇编路径，Class 21291 的定义状态为 committed2，
  字典记录为 CID+1，规范 Class 与提交镜像相等，类初始化状态为 2。
  bootstrap 依赖 7283、16884、16883 同样具有独立真实提交，不以镜像或来源计划充数。
- 独立首错进程同时观察真实加载器、模块 38、非空工厂 PD 与访问 PD 一致。
  只写调试寄存器，没有改 Context、Java 对象、代码或定义状态。
- 额外的 880 对象测试映像保留原始游戏调用、返回值与完整原始 Context。
  12 项测试使用真实服务/事务/堆，未替换 Java 回调、镜像、PD 或字典；重复正例不改变
  定义 token、E1、提交阶段及目标类初始化状态。错误加载器、名称边界、空 Core 和双通道
  入站错误得到各自预期结果。测试映像不是交付图，未增加玩家按钮。
- 查询模型按原始 Class/Code、当前 JCLS、完整注册表和新 epoch 重新核对，未扩展查询覆盖。
  本轮不重新发射 Java Code：全部 871 个保留对象字节不变，包含 388 个带 Java UID 符号的对象。
  继续保留其历史自研编译器来源；新生成器的输出等价性仍未声称得到验证。

下一首错来自 `boom_runtime_module_class_find` 自身，真实帧中的 NameID 为 51286，
对应原始 `sun/text/resources/cldr/ext/FormatData_zh`（Class 19825，platform / jdk.localedata）。
该名称不在当前有限 JRT 目录中；它的 5 字节构造函数已选中，但 17549 字节
`getContents()[[Ljava/lang/Object;` Code 尚未选中。下一步同时补齐定义闭包和原始方法翻译，
不把本次 LocaleDataProvider 成功扩大成全部资源类或完整游戏成功。

## 历史请求（v907）：不是缺少 Java 方法体

只读观察解码到平台加载器 `1`、NameID `53232`，对应原始
`sun/util/resources/provider/LocaleDataProvider`（Class 21291）。
原始来源是 JDK 21 的 `jdk.localedata`，当前既有模块 ID 为 `38`。
实际定义目录和共享归档目录均缺少该类的行。

独立首错进程保留 `kind=20 / PC=17 / UID=67882 / depth=78 / pending=0`。
写入方仍为共享归档引擎的 `csar_error`，调用者为 `boom_class_shared_archive_find`；
本轮没有另外记录具体条件跳转，不把 Context 中的 `ConcurrentHashMap.putVal` 当作缺失实现。

在同一次只读观察中，真实平台加载器、模块 38 和普通保护域工厂返回根均非空。
工厂根与类访问域根相等，绑定标志为 1，而该类的规范 Class 根仍为 0。
这些是运行中的真实对象，不以来源计划中的“将创建”代替。

## 独立 JRT 来源规则

长期工具 [runtime-module-definition-source.py](../scripts/runtime-module-definition-source.py)
将以下事实交叉核对，而不是把平台模块伪装成应用 JAR：

- 锁定的运行时映像、系统类目录、模块快照和原始 Classfile 身份一致。
- 重新解析原始 `module-info.class`，核对完整 SHA256、声明、`ModulePackages` 与包归属。
- 原始定义加载器必须为 platform，保留既有具名模块身份；排除生成类与变换类。
- 保护域必须来自既有非空普通工厂配方，CodeSource 精确为同一映像的 `jrt:/<module>`。
  不绑定 bootstrap/null 保护域，也不新造权限对象。
- 保留完整原始方法、字段、初始化器、实例布局及 TYPE/JCLS/MHRM/NMTH/RTYP 身份。
  元数据资格不授予 Java Code、native 实现、类初始化或对象分配资格。

首个规则仅覆盖普通平台类及其**已分别核对的 bootstrap 父类/接口闭包**。
平台父类递归、其他加载器及未覆盖形态不从此规则获得隐式许可。

## 历史闭包与候选数据（v907）

| Class | 原始类型 | 定义策略 |
| --- | --- | --- |
| 21291 | `sun/util/resources/provider/LocaleDataProvider` | 既有 policy1，platform / jdk.localedata，非空 PD |
| 16883 | `LocaleData$CommonResourceBundleProvider` | policy5，保留原始抽象普通类，bootstrap / java.base |
| 16884 | `LocaleData$LocaleDataResourceBundleProvider` | policy5，保留原始抽象普通类，bootstrap / java.base |
| 7283 | `java/util/spi/ResourceBundleProvider` | policy2，原始抽象接口，bootstrap / java.base |

独立的 Object VM 根沿用已有入口。完整 bootstrap 获取顺序为
`4591 → 7283 → 16884 → 16883`，随后才有资格尝试定义平台子类。
这四个类型共有 7 个带 Code 的原始方法，均已在当前汇编选择中；另一个方法保留抽象声明。
本轮没有新增 Java Code 或名义 ID，也没有用诊断入口冒充 Java 实现。

候选使用一个新来源 epoch，追加原始字节，并重新连接全部定义/匹配器位置与归档索引。
所有旧字节、定义策略和依赖保持；既有生成类的资格也保持原样。
当前 registry、definition、archive 和两个 Manifest 的完整来源重放通过，
对应候选来源已生成，但**尚未完成所有运行中 epoch 消费者的重绑定与实际接入**。
零初始状态保持，不预填已定义类或加载字典。

## 历史已执行验证（v907）

- 16 项新来源测试、8 项 bootstrap 结构测试、12 项具名类目录测试通过。
  原有资源构造来源工具的 34 项案例也通过，共 70 项来源测试/案例。
- 四个原始类的独立两次资格核对结果一致；完整候选定义、匹配字节和归档行重放一致。
- 对实际闭包的 10 项损坏视图均被拒绝，覆盖旧 epoch/字节/索引、父策略、错误加载器、
  模块替换、预填 PD、冒充执行资格与重复类身份。
- 一次新的真实原版入口首错观察核对实际加载器、模块和 PD；只改变调试寄存器，
  没有修改 Context、Java 对象或代码。

来源测试不是新增运行时入口的原生执行测试。本轮没有新链接游戏映像，
没有把候选目录记为 Class 定义或启动成功；现有自研后端和汇编 DLL 保持不变。
测试与辅助 Python 均以隐藏进程运行，详细回执和候选文件保留在忽略的
`.boom/archive-request-v907-a`，不上传生成物、原版输入或临时脚本。

## 汇编入口实现与验证范围（v908）

新增 [汇编运行时服务](../native/providers/runtime_module_class_loading.asm.inc)和
[来源绑定工具](../scripts/runtime-module-class-loading-source.py)：

- 应用 JAR 行未命中且尚未取得归档所有权锁时，按真实 Core、加载器和规范 NameID 路由，
  不写死 LocaleDataProvider 的 CID 或 NameID。所有既有 JAR 获取过程保持原样。
- RMDF80/1 只绑定已核对的 CDB Row64、现有注册 PD 根槽及同一来源 epoch。
  校验完整字节范围、Classfile 头与校验和；类身份仍来自锁定来源及完整物理绑定，不靠 FNV 认证。
- 核对真实加载器单例、模块、非空 PD、原始 bootstrap 依赖，然后调用现有定义事务。
  该事务继续负责真实保留、提交和回滚；原始 `defineClass1` 的全部过程保持不变。
- 新定义和已有定义都核对规范 Class、实际堆归属、加载器/模块字段和真实 CLPD 返回值。
  保留双通道 Context 错误，不预填 Class 或加载字典，不调用目标 clinit，不新增 oop 根。

88 项来源测试/案例通过，其中包含 11 项新增绑定测试。3 个服务/数据单元及 5 个 epoch 数据单元
完成独立 actual/canonical 成对汇编。旧定义单元的 21 个过程逐过程源码保持，归档单元只改
`boom_class_shared_archive_find`，完整单元逆变换通过。这些证据仍不等于新增 VM 入口已经执行。

对当前全部 878 个实际对象逐个扫描来源 epoch 的原生字节，并与源码十进制/十六进制字面量
交叉核对：5 个现有数据所有者共 12 处旧值全部对应。匹配器、归档和 Manifest 候选沿用
前一阶段的完整生成，loaded-query 数据只改变 epoch，并保留完整源码逆变换；无新 ID 或签名容量。
v909 已通过维护的来源转换器完成查询协议重绑定并与实际数据对象一致；
不把此前的扫描或成对汇编单独当作协议接入证据。

448 项当前 Rust/native 输入重新构建编译工具，22 项来源、66 项发射、7 项原版重放和
15 项批编译测试通过。原版重放工具与旧版本字节一致；生成代码工具的新二进制不同，
已保留差异事实，不以输入源码未变代替输出等价证明。
v909 只替换原生服务和元数据，逐对象保留旧 Java Code 及历史工具证明；新工具仅作为今后的
发射工具，不把旧对象重新归功于它，也不声称重发射等价。游戏汇编 DLL 未修改，服务位于 EXE。

## 后续执行验收

继续补齐原始基础区域数据方法及后续真实启动依赖，完成相应物理绑定及真实入口回归；
使用新生成器发射旧生成类时，仍须完成适用输出重验证，历史对象保留不冒充这项验证。
完整客户端、世界、汇编 Vulkan 游戏渲染、游戏侧多核/GPU/内存性能及最终玩家启动流程仍待验收。
