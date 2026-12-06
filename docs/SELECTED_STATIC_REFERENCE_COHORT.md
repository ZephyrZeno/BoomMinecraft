# 已选择原版代码中的静态方法引用批次

已将871个标准静态方法引用工厂及其原版依赖接入512对象汇编镜像。原kg的CP247无捕获工厂成功返回，观察到的生成类型ID为112951，捕获区与引用前缀均为零；Context的kind／pending均为零。

实际入口新的第一停点是原`kg.<clinit>()V`，UID490016、PC27、CP274、诊断行4647。Main初始化／调用／返回仍为110，仍是服务器帮助入口的开发验证。完整原版启动、世界创建、客户端画面、自研汇编Vulkan对原版渲染的完整适配、启动器完整启动闭环及游戏内多核／GPU／内存优化尚未完成。

## 原版来源与编译范围

库存从实际507对象父图中仍为诊断入口、且调用者已实际选入的3573个现场开始，接受871个标准静态引用，涉及398个host、859个不同目标和22个bootstrap host现场。20个共享CP现场保留全部原指令出现位置。已有192个普通追加类保留，共形成1063个追加类；312个HCD槽和39个模板保留。

捕获字段为250个引用和95个标量（89个int、6个float），其中五个引用字段为数组。没有扩大原支持的签名与访问权限边界；非标准bootstrap、实例句柄、基本类型结果、其他捕获宽度、访问限制或不支持的适配继续明确拒绝。

新增选择2272个原Java方法、6072个原编译器过程和885个原类状态；新增2091个引用静态字段及394个标量静态字段。所有原Class、Code和缓存编译过程重放，原Java方法体通过自研字节码到汇编路线提供，没有JVM／GraalVM回退。首次普通工厂投影的目标／调用方法保留，后续补选十个真实原SAM调用方法及其依赖，提供缺失的实际分派表；没有制造空表。

229份新完整原分派表、1213个原调用现场、1442个原表／约束片段、15份concat和77份handler数据保持完整。Function3／Function4表在其原实际对象中扩展；临时联合投影拆回原所有者。规范表重放对象不再重复链接。所有未选择目标保留诊断。

## 新增的来源边界

- `normal-lambda-static-inventory-source.py`先验证实际bootstrap句柄、描述符及三个常量的tag，再调用冻结的静态引用API。原record ObjectMethods的三参数bootstrap不会被误认成Lambda。
- `normal-lambda-static-mirror-runtime-source.py`保留java.xml／java.rmi原bootstrap host的loader0及非零原module身份，逐个核对锁定镜像索引，不改写成java.base或app身份。
- `normal-lambda-inherited-dispatch-source.py`从原Class与类型继承关系选择Object方法或唯一具体最特定默认方法；原表、约束及旧行保留。歧义、抽象遮蔽和特殊调用者语义继续拒绝。依据[JVMS方法选择](https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-5.html#jvms-5.4.6)；这些来源核对不证明业务目标实际完成。
- 两个`original-*-diagnostic-source.py`扩展分别核对七个未实现的JNA静态native声明，以及预检查期间发现的原invokedynamic。六个native现场的原调用者已选入，一个仅为缓存预检查来源；协议库存中有三个仅为缓存来源的调用方法。它们的选入状态明确保留，不增加Java或native实现，不伪造返回值。原严格选入调用者API保持不变。
- `normal-lambda-member-data-lines-source.py`仅分行MHRM接口holder的十进制DWORD列表，保持全部数据值、顺序和其他字节相同，以避开MASM单行长度限制。完整逆变换、重复长行和非法输入拒例均检查。

这些优化和适配绑定原Class／Code摘要、原加载身份、生成Class及命名空间。未来类变换、加载域变化或方法替换必须使旧资格失效并重新生成；模组兼容尚未完成。

## 验证范围

| 检查 | 实际范围 |
| --- | --- |
| 库存 | 三组／404拒例，全部871合同及原调用者／目标重放 |
| 原型投影 | 五组／五拒例，全部生成Class、字段／方法身份、数组原类型、全汇编和失败根bank |
| 模块镜像 | 三组／18拒例，两个真实非java.base bootstrap身份及40个旧静态记录的保持 |
| 继承分派 | 六组／五拒例，10695个来源选择案例，其中177个使用继承扩展 |
| native声明诊断 | 三组／十拒例，七个真实声明／原调用者及全部旧诊断过程的完整逆变换；零native实现 |
| 协议预检查诊断 | 三组／六拒例，1543个真实原现场，明确三个缓存预检查调用者，零新增Java实现 |
| 数据分行 | 三组／六拒例，真实完整MHRM及重复长行逆变换，零游戏指令更改 |
| 受控ASM | 96674例／871现场；实际生成COFF与根bank，测试替身提供Java目标、堆、类型和Trace服务 |
| 开发JDK | 2718例／871现场；真实Class定义、工厂、字段、loader／module／nest、空接收者及进入原目标前的错误转换 |
| 签名 | 293条完整键／17当前所有者，413次真实ASM规范化调用，没有新键 |
| 输入 | 3,985份不同输入摘要通过，原输入的可选SHA1也继续检查 |

受控ASM使用256字节分配单元，覆盖当前捕获布局；大批量导出采用LINK响应文件。开发JDK测试没有调用原业务SAM目标，引用捕获取null，int／float按原始位模式验证。fixture中的受信Lookup仅用于开发对照，遵循[隐藏类定义所需权限](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/lang/invoke/MethodHandles.Lookup.html#defineHiddenClass(byte%5B%5D,boolean,java.lang.invoke.MethodHandles.Lookup.ClassOption...))；JDK、Python和夹具都不属于交付游戏运行时。没有读取账号或登录会话。

## 实际图、入口与清理

| 项目 | 结果 |
| --- | --- |
| 图 | 512对象，替换61／增加5／保留446，230个实际且唯一的元数据所有者 |
| 改变对象／PE | 全部66个改变对象（65组实际／规范COFF配对及一份替换的常量池ROM）加三个保留依赖，69对象完成字节、重定位、BSS、unwind核对；没有声称全部512对象重新物化 |
| 容量 | type113190／method540260／field195753／runtime rows107304 |
| 根 | 完整81段，选定71段／51319格，新失败bank871格／6968字节，FRAME1352 |
| 原静态根／UFST | 32409格／30841行，旧字段绑定及根索引保留 |
| 原可见栈帧 | 86603条，另追加2613条生成StackWalker方法元数据 |
| 入口 | 自然退出86、无超时，System阶段123完成，Main110，cleanup7、native_error0、held0 |
| 诊断 | 退休1838个已履行入口；新native仍为诊断，原未选择目标保持完整 |
| 清理 | 删除27个依赖核对后确认无引用的旧生成文件；清理时磁盘空闲变化0.13GiB，清理后E盘可用115.11GiB；实际512对象、EXE／DLL及65组改变配对散列复核相同 |

只读硬件观察仅更改自有测试进程的调试寄存器，没有写Context、Java数据或代码。成功观察原kg工厂返回，不证明全部871工厂、SAM、原Java业务目标、GC或完整游戏已完成。宿主构建并发不等同于游戏内多核优化；本轮没有测得游戏性能提升。Python及辅助构建／测试进程无窗口执行，日志和失败尝试分别保留。清理保留源码、原版输入、存档及必要验证记录。

## 本地验证回执

以下文件位于忽略的`.boom`中；摘要对应本轮实际结果。

| 记录 | 本地文件 | 字节 | SHA256 |
| --- | --- | --- | --- |
| 完整工厂来源 | `.boom/selected-static-reference-cohort-v777-a/source-b/verification.json` | 23978917 | `8023c5ce95f9af9cae4df20919d45921ce05f867261ac59eb90a42b6d1cc115c` |
| 协议库存测试 | `.boom/selected-static-reference-cohort-v777-a/inventory-tests-b/verification.json` | 303715 | `0aed1bb81c10850027ff0a66f02f28f548e850969eebcc8976ec54e4fe745e06` |
| 原型投影测试 | `.boom/selected-static-reference-cohort-v777-a/projection-tests-a/verification.json` | 534162 | `8eec9b3d32ee421a2a34e853824cadf07e4bac3456701c5195d4a546e0f0c145` |
| 受控汇编 | `.boom/selected-static-reference-cohort-v777-a/native-tests-b/verification.json` | 10528857 | `890d6fc92c9d3f6262c84c8e741e9d1b3748abb824cbe4572db2a5c48812a243` |
| 开发JDK工厂 | `.boom/selected-static-reference-cohort-v777-a/factory-jdk-a/verification.json` | 560271 | `8d40136ca658a13004b14c237e09fd1d6b2f3fe5cae617b465e8127ced53b5e2` |
| 继承分派测试 | `.boom/selected-static-reference-cohort-v777-a/inherited-tests-a/verification.json` | 16284644 | `ce55e8e24f70663f5106f614902bebe1e34bcb89ca57ffb802fa28a9c65801dd` |
| 原生声明诊断测试 | `.boom/selected-static-reference-cohort-v777-a/native-declaration-tests-c/verification.json` | 37459 | `e755e70456c299b1e535d3bb8f3c1af06ce1851c8495fd5de0d8f9ee599297d4` |
| 预检查调用诊断 | `.boom/selected-static-reference-cohort-v777-a/preflight-protocol-tests-a/verification.json` | 3869480 | `4dd4d08fa54ba676b3a146cbb7d44e9280c78630902310fee2fae616a0355456` |
| 完整链接 | `.boom/selected-static-reference-cohort-v777-a/image-b/verification.json` | 79522614 | `aac8f20f98b757ffa3534bb7950ee022fb88d35b61154348e83ae24c3d2584d3` |
| 全部改变对象PE | `.boom/selected-static-reference-cohort-v777-a/PE-b/verification.json` | 79578377 | `62410d5252d5456601d513acf389fbec22b0bf2d57e97374b384a4fde7b169b6` |
| 严格入口执行 | `.boom/selected-static-reference-cohort-v777-a/run-b/strict-reports.json` | 20033 | `6487c7083fec576d00e4341b1b7738d50d384260588deb9e4f8682695348299b` |
| 原kg工厂观察 | `.boom/selected-static-reference-cohort-v777-a/factory-observation-a/verification.json` | 6200 | `704d8a499601286524114f581f61b3c2cdb2fddd8b69b149e4dfb9d8d0a41d86` |
| 下一实际停点 | `.boom/selected-static-reference-cohort-v777-a/next-source-stop-a.json` | 9490 | `38bb4d2a1b8e458190fd3624166aa5d043ef7485d9dd71e679c31477c7adc8a6` |
| 当前上下文核对 | `.boom/selected-static-reference-cohort-v777-a/context-current/verification.json` | 26912 | `2b3cedcf98ab911efe3ee9fb55819f9944ead830dfcf17776517894b189f5b5d` |
| 清理后散列核对 | `.boom/selected-static-reference-cohort-v777-a/post-cleanup-actual512.json` | 244588 | `76ac4b825172e47525001ba090a77a6f64e09e11c78d34817d7c76aa89450550` |
