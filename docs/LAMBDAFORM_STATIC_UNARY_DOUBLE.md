# DMH 静态调用的单个 double 参数

原版实际请求的863字节 `java/lang/invoke/LambdaForm$DMH.invokeStatic(Object,double)int` 已接入492对象汇编镜像。只读观察确认该隐藏类已定义、初始化并保存真实LambdaForm4925 ClassData，失败根为0；其内部类型ID为112257，原类名不变，其余七个新槽本次尚未定义。

原版入口已越过此前的隐藏类请求，推进到 `axw.a` 中的Lambda工厂调用。System三阶段完成，Main110；本次自然退出86，无超时，清理7、native error0、退出持有monitor0。完整原版、世界、客户端画面、启动器完整启动闭环和游戏内多核优化尚未完成。

## 原输入和全64位参数

当前Class的SHA256为 `dcceffeeb16cfa15b5e669aa9fdfce18c8ae3ada76b55dd4fbc9e8907cb3c37b`。[来源校验](../scripts/derived-lambdaform-static-key-source.py)与[上一轮](LAMBDAFORM_STATIC_UNARY_FLOAT.md)保存的资格记录一致，保留原 `internalMemberName`／UID45855、ClassData helper／UID47111和Code0 kind2声明／UID46748。

double来自Java局部变量1、2，MemberName位于3；转换、调用和返回分别位于PC7、10、13。完整签名为 `(DLjava/lang/invoke/MemberName;)I`，原始参数数2、Java参数槽数3，没有隐式MethodHandle接收者。入口引用仅局部变量0，调用时局部引用为0、3，操作数引用仅索引1的MemberName；double的两个Java槽和int结果均不作为GC根。

## 验证范围

| 验证 | 结果与范围 |
| --- | --- |
| 当前单double来源 | 四组接受／32拒例，核对原helper、category2局部槽、引用图和独立类型编号 |
| 当前生成Code | 568项受控ASM，覆盖八个定义槽的入口和body、完整64位、正负零、无穷、quiet／signaling NaN、次正规数和异常传播 |
| 当前开发JDK | 相同Class的38项检查，目标预先初始化，覆盖十四个不同浮点位值、两份隐藏身份、ClassData、错误输入和真实目标异常 |
| 完整键和内联签名 | 八键／17拒例，以及八个内联键／15拒例 |
| 既有单float、单long、双参数和初始化路径 | 逐项复核原回执输入散列，保留原执行范围，没有记作本轮重跑 |

[浮点JDK工具](../tests/derived_lambdaform_static_fp_jdk.py)、Rust编译器及正式汇编实现均未改动；保留287项Rust库测试原始资格，没有写成重新执行。JDK只对quiet NaN载荷作断言；signaling NaN原始位由[汇编测试](../tests/derived_lambdaform_static_key_native.py)检查。空值和非MethodHandle不得进入目标；目标异常须来自真实目标调用。

受控ASM使用汇编目标回调，JDK仅作开发参考。生产签名桥和typed Static保留十五组／40次请求资格，两份原对象在当前图中各出现一次。原版静态目标、目标初始化成功、虚目标、整数getter返回及ObjectMethods初始化完成仍未得到直接证明。

## 镜像和连续非初始化请求

本次和上一份实际输入都是非初始化请求。开发驱动保留真实模式及已修正的签名输出目录；没有按样本顺序切换初始化模式，没有更换原helper或改变Java Code。观察器继续只修改调试寄存器，保留逐段可读性检查和原读取预算。

定义库扩至312槽／39模板，保留此前304个隐藏身份及138个普通生成类。类型、方法、字段和运行时容量分别为112265、537485、195360和106379；容量不是实际加载数量。完整根快照76段，提供者根66段／50394格，FRAME1272字节；普通静态根29428格和UFST28354条保持。

十七个签名来源含293个完整键：292个ABI1和一个ABI2，405次真实汇编规范化。十六个既有签名机器所有者同步容量，新八键保留在新支持对象内。MHVD的12,183个原声明、约束、表编号和入口保持，容量及DSPV行同步。

十九个运行时元数据、三十七个消费者及两个Code／支持对象共58组成对汇编、116次ML；常量池ROM另行核对。替换57对象、新增两个、保留433个，共492对象。全部59个改变对象及三个保留依赖，共62个对象通过实际PE核对，覆盖字节、重定位、BSS、unwind和命名闭包；没有把492对象全部计作本轮重新物化。210个元数据所有者在实际图中且唯一，运行时DLL和65270项PE导出保持。构建并行不作为游戏内多核优化证据。

辅助进程继续无窗口执行。进入本轮构建前，已在依赖闭包检查后另外清理8个旧产物、回收约0.03 GiB，并复核当时490对象镜像和57组产物散列；保留此前89.04 GiB的独立清理回执。两次清理未重复计算，原版输入和存档不在删除列表内。

## 新的实际阻塞点

首个持久化诊断位于原版 `axw.a(IILjava/util/function/Function;)Lcom/mojang/serialization/Codec;` 的PC6，UID184299，深度7，pending为0。原Code的SHA256为 `17fabe144dd92ed8956af51ce08cc1aebf47ce425dccef6bc96bd6241f85fe34`。原字节确为 `invokedynamic #326`，诊断行2435与实际保留诊断对象中的行和停止stub一致；没有将Main最后传播到PC130的记录当成原始调用位置。

该标准LambdaMetafactory工厂捕获两个int和一个Function，返回Function，SAM为 `apply(Object)Object`，实例化签名为 `(Integer)DataResult`。实现为同一原版类的静态 `axw.a(int,int,Function,Integer)DataResult`，UID184361。现有[精确类型Lambda来源规则](../scripts/normal-lambda-exact-primitive-source.py)已完成资格核对，提出16字节捕获布局：Function引用位于偏移0，两个int位于8、12，引用前缀仅一格。

这只是下一调用的来源契约，尚未预留身份、生成工厂／SAM、编译接线或执行。它是原版调用点的诊断，不是新抓取的一份隐藏Class文件。最初按旧kind20预期执行的检查正确失败；随后使用已有解析器的45057分支核对原始退出86与报告，没有修改报告、游戏Code或Context。

回执位于忽略目录 `.boom/lambdaform-static-unary-double-v772-a`，包含当前来源／ASM／JDK检查、`component-audit-a.json`、`SignatureSource/qualified-b`、`image-a`、`PE-a`、`run-a`、`frontier-a`、`diagnostic-source-a.json`、`next-source-stop-a.json`、`next-lambda-contract-a.json`和210所有者的 `context-current/handoff.json`。一次性PowerShell、Python和诊断输出均保留在忽略目录。没有使用账号、Computer Use、JVM回退或OpenGL交付回退，没有执行画面或世界验证。
