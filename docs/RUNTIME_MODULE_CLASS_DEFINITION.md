# 平台运行时模块类：来源闭包与定义边界

## 当前结论（v908，汇编入口与成对汇编阶段）

已实现平台 JRT 类的独立来源核对和定义目录生成工具。
`LocaleDataProvider` 及三个原始依赖完成两次独立来源重放，候选字节目录由 1092 增至 1096 行。
独立的汇编 JRT 获取入口及其来源绑定已实现；服务、归档路由和所需数据共 8 个单元、
16 次成对 ML64 汇编通过，完整非调试 COFF 的字节、符号和重定位一致。
**候选尚未整图接入，新增入口的真实 VM 执行仍未验证。**
真实游戏图仍为 v906 的 878 对象，System 111 / Main 000；完整游戏和世界尚未启动。

## 实际请求，不是缺少 Java 方法体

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

## 原始闭包与候选数据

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

## 已执行验证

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
查询协议模型的正式重绑定仍待完成，扫描结果和成对汇编不冒充协议接入完成。

448 项当前 Rust/native 输入重新构建编译工具，22 项来源、66 项发射、7 项原版重放和
15 项批编译测试通过。原版重放工具与旧版本字节一致；生成代码工具的新二进制不同，
已保留差异事实，旧生成代码的重新验证仍待完成，不以输入源码未变代替输出等价证明。
游戏汇编 DLL 未修改；新增服务作为 EXE 提供者单独汇编，未据此发布新的游戏图。

## 下一接入与执行验收

完成查询模型协议重绑定与旧生成代码重验证，再做真实 VM 正负例、整图 COFF/PE/重定位核对，
再以真实原版入口和既有完整报告回归确认推进。
完整客户端、世界、汇编 Vulkan 游戏渲染、游戏侧多核/GPU/内存性能及最终玩家启动流程仍待验收。
