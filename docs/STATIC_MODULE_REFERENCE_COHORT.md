# 公开模块静态方法引用与原类型适配

已将887个新增标准静态引用工厂及1583个原方法接入517对象汇编镜像，其中26个工厂跨原来源，并按原模块访问边界校验。实际观察到原kg的CP274工厂返回，生成类型ID为113982，Context的kind／pending、捕获区及引用前缀均为零。

实际入口新的第一停点是原`kg.<clinit>()V`，UID490016、PC77、CP312、诊断行4651。Main仍为110，本轮仍属于服务器帮助入口的开发验证。完整原版启动、世界创建、客户端画面、自研汇编Vulkan对原版渲染的完整适配、启动器完整启动闭环及游戏内多核／GPU／内存优化尚未完成。最终VM报告可能经过清理路径改写；第一停点以只读硬件观察为准。

## 原版来源和汇编范围

从当前实际512对象父图、已选原调用者及4245个真实诊断现场发现887个兼容工厂，涉及530个host和876个目标。26个公开跨来源工厂中20个为单一CP现场、六个保留全部共享CP出现位置。其余861个沿用既有规则；此前871个合同、生成Class字节和访问边界保持相同。

新模块规则只接纳REF6、公开具体静态Java声明及受支持的引用签名。冻结的来源API继续验证注解、JPMS可读／导出关系和引用加载约束。生成Class及实际ASM保留擦除参数到实例化参数的检查、向原实现参数的适配和返回值到实例化结果的转换，并记录真实PC。原kg的CP274调用`Sets.newHashSet(Iterable)HashSet`，实例化SAM为`(List)Set`。引用结果的调用时检查依据[Java 21 LambdaMetafactory约束](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/lang/invoke/LambdaMetafactory.html)；没有将可运行时检查的结果转换误设为链接时子类型要求。

新增选择1583个原Java方法、4434个原编译器过程和312个原类状态，增加467个引用及345个标量静态字段。Function5／Function6原接口状态和四个真实缺失SAM调用根及其依赖补齐；165份完整原分派表、1061个调用现场、1226个表／约束片段、40份concat和44份handler数据保留。表42654在原serialization-codecs实际所有者中扩展，表42873在原Codec-family实际所有者中扩展。临时联合投影拆回两个原所有者，规范分派重放对象不重复链接。

新增捕获字段为113个引用及九个int，其中包含原数组类型。生成Class常量池中的数组描述符经锁定的原运行时类型索引解析；例如`[I`不会被当作普通Classfile名称，也不分配替代身份。成员目录检查复用一次完整且不可变的来源检查，逐个验证原ClassRows64行；模块身份仍由原模块索引提供。两项均属于构建工具优化。

## 明确的未实现边界

完整分派库存保留1619个未选目标，其中1599个已有缓存汇编，20个原方法在操作数验证阶段失败。后者的实际原调用操作数指向输入中缺失的Commons Logging／旧Log4j类型。新增资格检查核对原Class、Code、调用PC／常量池、加载域缺失结果和锁定缓存，保持失败阶段与category2诊断。其余未选Code继续使用category1诊断，不制造缺失类或方法实现。

另有15个新的原静态native声明以及1227个协议预检查现场，继续保留有来源的诊断。Linux epoll等声明没有因当前为Windows而从完整数据中删去；也没有给它们提供伪造返回值。1225个已由原Code或工厂履行的旧诊断入口经完整逆变换退休，其他来源字节保持相同。

原来源／加载身份、模块、Class与Code摘要、全部共享CP位置以及生成命名空间构成资格边界。未来类变换、方法替换或加载域改变需要使这些资格失效并重新生成；模组兼容尚未完成。

## 验证范围

| 检查 | 本轮实际范围 |
| --- | --- |
| 原来源 | 五组／23拒例；全部887合同、26个模块工厂和871个此前合同 |
| 原型投影 | 五组／五拒例；全部Class、字段、方法、实际ASM和失败根bank |
| 成员索引 | 三组／七拒例；530个原host与冻结读取结果相同 |
| Class常量池 | 4032条绑定，四个数组Class常量，七个拒例 |
| 缺失操作数诊断 | 五组／13拒例；1619个完整目标、20个原失败方法及完整追加／保留逆变换，索引查找与冻结读取结果相同 |
| 受控ASM | 97078例／887现场；实际生成COFF与根bank，受控Java目标、堆、类型、Trace服务 |
| 开发JDK | 2548例／887现场；原Class定义、工厂、字段、加载／模块／nest及进入目标前的转换检查 |
| 签名 | 293条完整键／17个当前所有者，413次真实ASM规范化，没有新增键 |

受控ASM和开发JDK检查不证明原业务SAM目标完成。JDK、Python及夹具仅用于开发对照，不属于交付游戏运行时；没有读取账号或登录会话。游戏逻辑与运行时仍走自研字节码到汇编路线，没有JVM／GraalVM回退。

| 实际图 | 结果 |
| --- | --- |
| 对象 | 517个；替换62／增加5／保留450，235个实际唯一元数据所有者 |
| PE核对 | 全部67个改变对象：66组实际／规范COFF配对及一份常量池ROM；另三个保留依赖，共70个对象完成字节、重定位、BSS、unwind核对 |
| 容量 | type114077／method542921／field195875／runtime rows108191 |
| 普通追加类／HCD | 1950个普通追加类；312槽、39模板保持 |
| 根 | 完整82段，选定72段／52206格；新增失败bank887格／7096字节，FRAME1368 |
| 原静态根／UFST | 33188格／31653行，原字段绑定和根索引保留 |
| 栈帧 | 原可见88186条，另2661条新增生成StackWalker方法元数据 |
| 入口 | 自然退出86、无超时；System123、Main110、cleanup7、native_error0、held0 |
| 清理 | 删除8个依赖核对后无引用的旧生成文件，清理记录的磁盘空闲变化0.01GiB，之后E盘可用120.36GiB；517个实际对象、EXE／DLL及66组配对散列复核相同 |

未声称全部517对象重新物化。只读观察仅更改自有测试进程的调试寄存器，不写Context、Java数据或代码。原kg的一个工厂返回不证明全部887个工厂、SAM、GC或完整原版已经完成。宿主并发构建不等同于游戏内多核优化，本轮没有测得游戏性能提升。辅助进程无窗口运行；失败尝试单独保留。清理保留源码、原版输入、测试世界及必要回执。

## 本地回执

回执位于忽略的`.boom`中。以下摘要对应实际验证结果。

| 记录 | 本地文件 | 字节 | SHA256 |
| --- | --- | --- | --- |
| source | `.boom/static-reference-adaptation-v778-a/source-a/verification.json` | 24605803 | `6042229151ad011efab02d23c09f7d70ff03a944552ce918ee787e0d840a22c7` |
| source_tests | `.boom/static-reference-adaptation-v778-a/source-tests-a/verification.json` | 736110 | `52a45e545db4e62361b28d4bd7d296fc289f04c5a2b2798cc981b87d71e7546e` |
| projection | `.boom/static-reference-adaptation-v778-a/projection-tests-a/verification.json` | 534704 | `b13a0d3413769e06a6c58f3d1804f86221066d35f366a67b14a998ccdb71b868` |
| members | `.boom/static-reference-adaptation-v778-a/indexed-members-tests-b/verification.json` | 298033 | `46df2d7487ad90ccf3b02bdbcfd429525125db6e824105ab5e1b4a1577344936` |
| CP | `.boom/static-reference-adaptation-v778-a/CP-binding-tests-a/verification.json` | 2031778 | `f990ce841bc843dd1f20c192da341a8b73e7653ecbf1a5c8c80014c479a8f0b0` |
| pending | `.boom/static-reference-adaptation-v778-a/pending-unavailable-tests-a/verification.json` | 3386279 | `49f48444459a64e2379ba3472a87d7c784a79543f3f2ffae2e3f283385c5c791` |
| native | `.boom/static-reference-adaptation-v778-a/native-tests-a/verification.json` | 10571915 | `615bdff5786f75e10b182d6d6f1e076986df83acc31f4f5de64bc2b224d99eb8` |
| JDK | `.boom/static-reference-adaptation-v778-a/factory-jdk-a/verification.json` | 562171 | `3a08c10e396070a4d86f5566bedc9bcd4003fc60a283e3d1672c686902f268a5` |
| build | `.boom/static-reference-adaptation-v778-a/image-b/verification.json` | 79998105 | `e467142c923e4da3552f2eccf846e51e296e121d733e678b8a694352c8fc5424` |
| PE | `.boom/static-reference-adaptation-v778-a/PE-b/verification.json` | 80055210 | `9b0e41246b9f4037eeb831cf8e418522efa0df7216e661b7b843d69d186c659d` |
| strict | `.boom/static-reference-adaptation-v778-a/run-b/strict-reports.json` | 19872 | `33988feda5b2f4b4f2c53c46a0874c78da5b859a292715c0ada0e33ce60b3b78` |
| factory | `.boom/static-reference-adaptation-v778-a/factory-observation-a/verification.json` | 6133 | `7474b957911d11da2ca3554ba072ba1739ad98291f71c9455eb25bc4d36952f6` |
| next | `.boom/static-reference-adaptation-v778-a/next-source-stop-a.json` | 9283 | `de154a5c1cc07e3e2bc7d47c4cd1e6ca92a66967bb0b5121abfae66507c054dd` |
| current | `.boom/static-reference-adaptation-v778-a/context-current/verification.json` | 29316 | `e51ce21f0144ada178ecfad9b1dd7b4f26309aadf2b4211aea90ea12909bf182` |
| cleanup | `.boom/static-reference-adaptation-v778-a/post-cleanup-actual517.json` | 244012 | `f48de1873930b410596e6ba317a22f9c9b8ad629e6749e030358ec8e36306240` |
