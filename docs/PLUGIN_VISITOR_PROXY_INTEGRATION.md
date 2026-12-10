# Log4j PluginVisitorStrategy 代理与加载器请求限定

## 结论（v878 · 2026-12-11）

实际捕获的 `jdk/proxy2/$Proxy11` 已转换成汇编，并由原始入口完成定义与初始化。十二类代理及依赖报告全部通过。执行随后越过代理定义链，停在原始 `Class.getGenericSignature0` 的 native 实现缺口。

**完整原版、客户端画面、世界创建和游戏内多核/Vulkan/内存性能验收仍未完成。** 本批为无账号的隔离汇编开发入口，没有 JVM/GraalVM 回退、桌面自动操作或其他启动器账号读取。

## 加载器和来源

新接口为 `org/apache/logging/log4j/core/config/plugins/PluginVisitorStrategy`（Class `51149`）。实际生成请求来自**应用加载器2、动态模块66 / jdk.proxy2**，原始 PD 为 NULL；与此前引导加载器0、模块65的两批分开限定。

- 采用现有应用命名类策略7，不复用引导命名类策略6。
- 原始接口已在真实Log4j Jar、字节匹配器和策略1定义目录中；保留该条目及其原始模块44，没有伪造新Jar成员或重复增加接口定义行。
- 原始Classfile、声明、Code/CP/PC及17条异常处理记录独立核对；完整原始代码经过配对汇编。
- 原版调用链负责真实Class镜像、定义提交、依赖提交和初始化；没有由观察器预填VM成功状态。

## 正式请求限定工具

新增 [`named-proxy-request-source.py`](../scripts/named-proxy-request-source.py)，把实际图、缺口、Classfile身份、清空的Context、原始参数、规范加载器根及同一次观察中的Module/包目录串成同一来源链。

- 根据明确加载器身份分别给出来源策略6或7；遗留字段名 `bootstrap_loader_key` 不改变应用加载器的语义。
- 继续调用既有完整规范加载器/Module/包校验器；不扩大自定义加载器或模组授权范围。
- 调用者对输入文件重新做摘要校验，Classfile仍由独立解析器和编译器核对；工具只做来源限定，不授予VM定义或执行成功状态。
- 本批真实应用请求已与既有编译器intake、命名空间预留结果完整比对；还用保留的真实Target引导请求重放来源限定，确认两个域分离且旧图不被修改。

新增16项单元测试覆盖加载器混用、非规范/未观察Module、包目录变化、旧图/PE/类数、已存在类、脏Context、非NULL原始PD和不完整Classfile切片。14组158项工具检查与额外5项完整字符串根投影检查通过，共**15组163项**。

## 字符串与根联动

本批CP98的接口全名字符串在当前已有字面量中没有来源。生成银行按原始UTF16内容接入现有全局String intern；新增一个字符串值及其两格根银行，未用临时不受GC跟踪的对象替代。

完整selected根目录与静止快照同步从112跨度扩为113，selected跨度从102扩为103、单元从55099扩为55101。所有旧根行/存储保留，原始Main及其他过程不变。普通静态根另行从73130增至73136，Class/模块/加载器根从116276增至116277。

有限JRT查询仍通过正式代际门控，在LINK前再次核对真正选中的数据：类型116146、名称53601、Source epoch `12956793240260305411`。原有两个平台查询候选与原始方法事实不变。

## 实际验证范围

| 项目 | 结果 |
| --- | --- |
| 新生成Class | `116145 / jdk/proxy2/$Proxy11` |
| 新方法/字段 | 8个生成方法、334字节Code、17条handler；5个静态引用字段 |
| 新编号 | 方法549103–549110，字段196576–196580；旧编号前缀保留 |
| 当前容量 | 类型116146、方法549111、字段196581、runtime rows 110260 |
| 当前链接图 | 827个对象；相对v877替换73个、新增13个 |
| 机器证据 | 85个配对汇编单元、1个只读COFF；86个变更对象核对当前PE及实际命名重定位闭包 |
| Source所有者/覆盖组件 | 554 / 299；不代表827个对象都重做了完整PE节核对 |
| 原始静态代码选择 | 92506个方法、45315个Class状态，本批未增加该集合 |
| 堆栈来源记录 | 94671 → 94679，旧行和负载保留 |
| MHCT | 429775行：ready76603、pending80839、gap272333 |
| 完整接收者表 | 重选6201个候选、113张表、4325行；实际汇编不变，没有裁剪接收者 |
| 实际十二类 | 定义提交与依赖阶段全部2，clinit全部2，镜像互异 |
| 原始入口 | 自然exit86、cleanup7、native error0、stderr为空 |
| 原版阶段 | System 1/1/1，Main 0/0/0；未完成游戏启动 |
| 文件复核 | 5681项当前及保留输入 |

## 下一处实际停点

原始native声明 `java/lang/Class.getGenericSignature0()Ljava/lang/String;`（UID41435）仍由规范停点 `boom_m41435` 提示未实现，诊断行106765，种类2、Class4484。该声明没有Java Code，未把它当作待选入的方法体。

传播后的Context为kind45057、UID504636、PC44；调用者是已经选中的Log4j `TypeConverterRegistry.loadKnownTypeConverters`。只读硬件观察与当前链接映射定位首写到 `boom_diagnostic_stop`，自然退出86；这不是新的Proxy字节匹配失败。下一阶段需要按真实Class的Signature属性实现对应汇编服务，并保留不存在属性时的原始语义。

## 清理与本地回执

仅对忽略目录内确认相同的生成汇编做原子硬链接去重：75个文件，约 **0.82 GB**。路径及SHA256保持不变，全部输入在清理后重新校验；源码、原始输入、存档和独立对象配对保留。无新工具安装；辅助进程无窗口运行。

以下回执位于本地忽略的`.boom`；生成映像、运行数据和临时脚本不上传Git：

| 回执 | 本地路径 | SHA256 |
| --- | --- | --- |
| 最终复核 | `.boom/plugin-visitor-strategy-proxy-v878-a/final-verification-a.json` | `bc60956ebe258cafbf312d7e0a4d8d74fdf922f679f304e1d9379a4ed4d2cab0` |
| 请求域限定 | `.boom/plugin-visitor-strategy-proxy-v878-a/request-domain-a/verification.json` | `18ca7c19fa7b6800bda20a06c6bf17cceeccd1e22ee1f6553b7c0c9ef136f2ef` |
| 当前 PE | `.boom/plugin-visitor-strategy-proxy-v878-a/PE-a/verification.json` | `15152f784f905f7b985e04e90b8dc9c634b73adf7dc9bdd760f00d6ac7d9540c` |
| 实际入口 | `.boom/plugin-visitor-strategy-proxy-v878-a/native-observation-a.json` | `23b48180750514693e0683fd088bdfc252cfa5a0cbb16e88ea8c28e3137827c4` |
| 原始 native 停点 | `.boom/plugin-visitor-strategy-proxy-v878-a/native-frontier-a.json` | `4c7389f900ac74fa012a27c7d8dd1a9a50597bb55bb8a380e7d7aad8472be253` |
| 清理后复核 | `.boom/plugin-visitor-strategy-proxy-v878-a/storage-cleanup-a.json` | `019378a0b24d288114d2d6e680a3e6d322219e5789b712deef4f2aa0baed7c6b` |
