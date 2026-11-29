# 原应用类的保护域初始化

当前原生入口已实际创建全部70个真实保护域，发布37,856条应用域绑定，并通过 Gate 的 Main 前置检查。后续已接入 AccessController 的原生域查询及构造器 MemberName 接口；Main 类初始化仍未完成。实际硬件观察的首个 kind20 写点来自类初始化失败桥中的真实 InternalError。后续有界读取确认了 linkToStatic(Object,Object,MemberName)Object 的实际句柄，最终 cause 消息另指向 linkToSpecial(Object,MemberName)void；签名多态链接尚待实现。最新实际镜像仍持有一个监视器、清理返回170；Main 方法体、客户端与世界尚未启动。

此前加入1,863个 Lambda 的267对象镜像通过独立 PE 重链接后，在日志初始化中退出70。硬件观察点捕获的首个 `VerifyError` 来自 AccessController 的调用栈域采集：`LoaderUtil`（class52025）尚未绑定保护域。外层 `SLF4JServiceProvider.initialize` 的 PC1 是后续记录的位置。后续接线已实际越过这个未绑定域检查。

`normal_access.asm.inc` 的域检查保持有效。当前入口以前只注册了域根表，并未为应用类创建和发布真实 `ProtectionDomain`。未物化异常还会使原同步块的 Throwable 处理路径无法匹配；实际报告保留了一个监视器，清理返回 170。这是后续失败，不能反推为最初异常来源，也不计作启动成功。

## 来源规划

`scripts/normal-protection-domains-source.py` 按原加载器、代码来源和实际签名集合建立域计划。它核对锁定的原 Class 内容、JAR 来源、JDK 模块来源，以及生成类与原宿主之间的明确关系。不同加载器的域不能合并，生成类不能凭相似名字继承权限。

实际原版计划包含 32,366 个应用加载器类，其中 27,956 个来自 JAR，4,410 个来自 JDK 命名模块；本次还核对了 1,863 个生成类的宿主。来源计划完整，不等同于运行时构造、权限发布或原版启动完整。

未签名 JAR 与已验证的签名 JAR 分别记录。运行时模块保留 `jrt:` 来源，不能改写成应用 JAR。原 bootstrap 宿主的已绑定空域继承也单独列出，不能通过给未绑定应用类直接设置 null 实现。

## 构建期签名检查

`scripts/verify-jar-signers.py` 使用指定的已有 JDK 编译和执行 `java/tools/VerifyJarSigners.java`。验证器通过 `JarFile(..., true)` 完整读取每个 entry，再取得该 entry 的 `CodeSigner`，导出公开证书 DER、证书链、时间戳和内容身份。所有生成文件留在新的 `.boom` 或 `dist` 子目录中。

这是翻译准备阶段的输入验证工具；交付的游戏运行时仍为汇编。验签不会把代码赋予 `AllPermission`，也不宣称完成证书信任路径验证。原服务器 JAR 的 6,148 个 Class 均取得真实签名；隔离副本中一个被修改的 Class 被 JDK 实际拒绝，报告签名摘要错误。

## 汇编发布引擎

`native/providers/normal_protection_domains.asm.inc` 提供：

```text
boom_normal_protection_domains_initialize(Context32*, PDOM80*, PDST48*)
    → Win32 状态码
```

PDOM80 包含原 Java AOT 工厂、参数、预注册的域根槽、Access 表和按 class ID 排序的绑定行。引擎先检查元数据和空根槽，再调用工厂，将真实返回对象保存在根槽中。全部工厂返回且 Java 深度归零后，它逐行调用现有 `boom_provider_access_bind_domain`。真实类型、首次非空、已有身份和活动帧检查继续由原汇编绑定器执行。

PDST48 分别记录失败阶段、域索引、类索引、已保存根数和已发布行数。构造异常保留原 Context；后续绑定失败保留已经创建的根与绑定，不会把部分完成记为成功。调用者必须在入口前注册整个根区，并串行执行启动与显式回收；这里没有自动 GC 或并发类加载完成的声明。

`tests/normal_protection_domains_native.py` 实际运行 MASM 组件，并调用原 Access 绑定器及原汇编堆、类型和帧服务。11 组用例覆盖域共享、全部绑定行、Win64 调用约定、构造异常、既有异常保护、空返回、类型拒绝、活动帧拒绝、部分发布、排序和输出别名检查。工厂和类型元数据在这组测试中是明确的测试夹具，不能作为原 Java 保护域构造的验收。

## 启动接线边界

正确入口在原 System 第三阶段和真实加载器建立完成后、第一次应用类初始化之前。工厂须通过原 Java URL、CodeSource 和 SecureClassLoader 逻辑构造域，保留 AppClassLoader 的权限集合、签名及动态策略语义。新对象的临时根和最终域根都要进入原生根快照。

`scripts/normal-protection-domains-assembly.py` 已生成真实原 Java 工厂：通过原 URI/URL 与 CodeSource 构造器，调用原 SecureClassLoader 的域缓存。签名域按验签得到的 DER 顺序调用原 X509CertImpl、X509CertPath 和 CodeSigner 构造器，保留原 null 时间戳；没有把签名域降级成未签名域。70 个工厂及 37,856 条绑定行已经实际汇编、链接；1,190 个临时／返回根已接入新增的第16段根快照。

派生原生入口已在 System 第三阶段之后执行这些工厂。一次实际运行用时约 1.58 秒，成功构造并保存前45个域，随后在索引45的签名域中遇到来源缺口，退出86；尚未开始发布任何域绑定，也尚未调用 Main。Jimage 与原生内存的两个严格资源检查器均通过。

该次停止点来自 EncodedKeySpec 原类初始化中的 CP46 Lambda：标准 LambdaMetafactory、零捕获、REF5，调用同包且可覆写的 `clear()V`。外层 X509Key.buildX509Key 的 PC14 仅记录失败发生在 `new X509EncodedKeySpec` 时，相关原类和构造器已经选入。[同运行时包的实例引用规则](PACKAGE_INSTANCE_LAMBDAS.md)随后将此站点与另外6个已有代码的站点一并接入，保留普通虚分派，没有把非 final 方法改为固定直调。

1,870类的更新来源计划仍有70个非空域及37,856条绑定行，bootstrap 生成类继承增加到761条。域工厂的汇编内容与前版一致，新增的调用、元数据和虚分派作为同一镜像链接。实际运行约2.34秒，退出70；原 CP46 未支持诊断不再出现，新的停止点为 `java.security.Security.initialize` 的 PC38，对应原错误抛出分支。该次依然保存45个域、未发布绑定、未调用 Main，监视器余量0，两个严格资源检查通过。

随后核对实际属性对象，固定 `java.home` 指向的隔离运行目录确实缺少 `conf/security/java.security`。原 `loadProps(File,null,false)` 在主配置文件不存在时返回 false，原 `initialize` 接着于 PC38 抛出 InternalError，与观察吻合。新增 `scripts/stage-runtime-security-config.py` 只打包指定 JDK 的原配置：要求源 JDK 与运行目录的 `lib/modules` 逐字节一致，并核对显式 release/modules 摘要；不同的已有配置不会被覆盖，目标不得经目录链接越出项目产物区。源、目标和配置摘要进入单独回执。12项测试包括真实 Windows junction、错版模块和执行中输入变化检查。

补齐该输入后，同一个可执行文件在新的报告目录中实际运行约1.11秒，越过了原 Security 初始化错误，退出86。新诊断明确指向未准入的 `sun.security.rsa.RSAKeyFactory$Legacy` 初始化；对应构造器和父类初始化代码仍需通过正常来源选择与自研后端接入。此次未重建或复制大型可执行文件，两个资源检查继续通过，依然未进入 Main。

安全配置准备应在启动输入准备流程中、模块资源完成后自动执行，并纳入启动缓存身份；当前实现已有独立开发命令，尚未改写既有冻结的启动配方。另经[宿主域映射的实际机器检查](GENERATED_DOMAIN_INHERITANCE.md)，当前 AccessController 已通过只读别名读取生成类宿主的域，761条 bootstrap 继承不需要再逐目标发布。来源规划工具自身不提供运行时验收，不能把其未验收标记解释为已有映射路径缺失。

实际启动还存在发布时机问题：System第三阶段已返回时，两个后台 Java Context 仍持有 TracePool 租约，原全局静默绑定器会返回170。新增的[汇编启动发布协议](STARTUP_PROTECTION_DOMAINS.md)以明确 owner、阶段、已注册根和 Main 前置边界处理非空域发布，26项原生协议测试通过；原 Java 工厂与实际入口的整合运行仍待验证。

后续[原始来源增量工具](ORIGINAL_SOURCE_DELTA.md)追加 RSA 公钥路径所需的15个原 Code、5个 Class、44个编译器函数及11个普通根槽。新代码来自原 Class 和自研后端的缓存过程，前81,477个 Code 和220,046个函数身份保持一致。反射构造器与方法表按新选择重建；其中还修正了既有 RMN 构造器表项误指向 Class 描述符的问题。跨对象的11个分派约束及5个异常处理表补充明确导出后，实际链接成功。

该开发镜像已接入新汇编发布引擎、Gate128 和 Main 前置检查，实际运行约2.31秒，退出86。原 RSAKeyFactory 初始化缺口已越过，当前停止点为原 `X509Key.decode` 的 PC45 虚调用：实际目标 `RSAPublicKeyImpl.parseKeyBits()V`（method142816）尚未选入。原诊断目录保留旧编号53553；不能用外层 decode 的位置代替实际缺失目标。两个严格资源检查通过，监视器余量0，清理标志7、错误0。

这次仍保存45个域、绑定0行、未调用 Main。Gate 正常封为 FAILED，状态31，保留工厂原 Context；实际域发布循环尚未执行。开发运行采用已通过实际／独立汇编比较的对象；随后完成的独立物理核对覆盖5个 Class、11个根、两份完整反射选择表、新增分派／异常数据，以及诊断对象的全部存续符号、重定位和段逆变换。最终证明已与这次实际链接和运行的同一组对象核对，并重新计算全部实际对象的摘要，未重新执行来源选择、汇编、链接或 VM；这仍不构成独立整 PE 重链接或完整游戏启动验收。

再追加公钥接收者路径的9个原方法、19个编译器函数后，实际运行约3.17秒，越过 `parseKeyBits()`，停止在 `CertificateExtensions.parseExtension` 的 PC22。实际诊断编号11172指向未选入的 `BasicConstraintsExtension`（class16500）初始化；后续将按实际证书的扩展 OID 和原注册表补齐对应类与反射构造器。本批没有新增 Class 或 native 接口，普通根保持29,286；两份配套数据对象的完整 COFF 与独立物理核对通过，删除8个旧停止回调且保留全部132,426个诊断编号。此次仍保存45个域、绑定0行、未进入 Main，Gate 正常封为 FAILED／31；两个严格资源检查通过，清理错误与监视器余量均为0。

来源计算采用已验证前缀上的原规则增量，约32秒完成；元数据另已验证逐行符号索引与原算法的实际输出逐字节相同，后续可使用线性扫描减少重复构建开销。这些时间是构建与验证耗时，不代表游戏运行性能。

随后按四份实际证书的扩展 OID 批量追加13个 Class、48个方法、158个编译器函数，普通根从29,286增至29,319。所有声明和方法体均来自原 Class 与自研后端缓存。反射表补齐19个未选构造器回调；实际链接又发现新虚表中的两个未选目标，补充为独立诊断后共追加21行，原编号保持。原代码和数据对象按同一实际内容复用，没有把这些未选目标改成空实现。

该镜像实际运行约3.36秒，完整构造了索引45的签名域及其后24个域。PDST48 返回状态0、完成阶段6、根70、绑定37,856；Gate128 状态为 MAIN、游标37,856、状态0，表明发布及 Main admission 已在真实入口执行。随后 Main 类初始化中的原日志路径触发诊断编号130795：实际缺口为 `java.security.AccessController.getProtectionDomain(Class)`（method56254），外层位置仍是 `SLF4JServiceProvider.initialize` 的 PC1。退出86，无超时；两个严格资源检查通过，监视器余量0、清理标志7、清理错误0。

这一结果完成了原保护域工厂与启动发布的实际路径验证。[Class.getProtectionDomain0 的独立汇编组件](CLASS_PROTECTION_DOMAIN_NATIVE.md)已通过17项原生测试，尚未接入实际镜像；当前 AccessController 的另一原生入口正单独补齐。其他类定义接口仍保留明确缺口。完整客户端、世界创建及游戏侧性能测量尚未完成。
