# DMH 静态调用的 double 参数

原版实际请求的868字节 `LambdaForm$DMH.invokeStatic(Object,double,double)int` 已接入484对象汇编镜像。只读观察确认类型112225已定义、初始化并保存真实LambdaForm4925 ClassData，失败根为0；其余七个新槽本次尚未定义。下一请求为882字节的 `invokeStaticInit(Object,double,double)int`，仍来自原 `ClassDefiner.defineClass`／UID47313／PC57。

严格入口检查通过：System三阶段完成，Main110，自然退出70，无超时，清理7、native error0、退出持有monitor0。完整原版、世界、客户端画面、启动器完整启动闭环和游戏内多核优化尚未完成。

## 原调用和完整64位参数

868字节Class的SHA256为 `2a0ed419c5408f709a624d2ea1d4ae7fd8e705f433444a09e0a89c587aa29830`。本轮[来源校验](../scripts/derived-lambdaform-static-key-source.py)与[上一轮](LAMBDAFORM_STATIC_INIT_FLOAT.md)保存的完整资格记录一致，保留原 `internalMemberName`／UID45855、ClassData helper／UID47111和Code0 kind2声明／UID46748。

两个double来自Java局部变量1、3，各占两个Java槽，MemberName位于局部变量5。原始Code为 `2ab800103a0527291905c00012b80018ac`，转换、静态调用和返回分别位于PC10、13、16。原始参数数为3，Java参数槽数为5；完整签名为 `(DDLjava/lang/invoke/MemberName;)I`，没有隐式MethodHandle接收者。

交付汇编和Rust后端复用已有D参数能力，未新增其他语言的游戏执行路径。核对全部Rust输入相同，保留287项库测试的原始记录，没有将其写成重新执行。[共享支持检查](../scripts/derived-static-entry-support-source.py)独立绑定原类型编号并核对引用图：入口引用仅局部变量0，调用时局部引用为0、5，操作数引用仅索引2的MemberName。double两半和int结果均不作为GC根。

## 验证范围

[受控汇编测试](../tests/derived_lambdaform_static_key_native.py)增加专门的double位值组，验证64位完整传递，包括正负零、正负无穷、quiet／signaling NaN载荷、次正规数、正负一及最大有限值。[完整键拒例](../tests/method_handle_static_key_source.py)现在同时覆盖J和D的两槽参数，拒绝把Java槽数篡改为原始参数数的完整包。

| 验证 | 结果与范围 |
| --- | --- |
| 原868字节来源 | 四组接受／34拒例，含D局部变量两半、操作数引用及独立类型编号检查 |
| 新生成Code | 456项受控ASM，覆盖64位边界、参数顺序、Context、pending和原PC |
| 新D/D开发JDK对照 | 相同Class的26项检查；目标预先初始化，核对参数、返回与异常行为 |
| 原非初始化F/F与J/J路径 | 使用修改后的测试工具重跑，分别456、440项受控ASM；保留来源与各26项JDK记录并重新核对其输入散列 |
| 原初始化F/F路径 | 保留456项ASM、26项JDK及四组接受／32拒例记录，复核输入散列 |
| 原初始化J/J、I/I、引用路径 | 保留各440、440、344项ASM及各26项JDK记录，复核输入散列；来源分别32、27、24拒例 |
| 生产签名桥和typed Static | 十五组／40次请求，含F／D原始位及真实GC，原生产对象继续使用 |
| 完整键和内联签名 | 八键／17拒例，以及八个内联键／15拒例 |

ASM测试检查signaling NaN原始位传递；[开发JDK对照](../tests/derived_lambdaform_static_fp_jdk.py)仅对quiet NaN载荷作断言。受控Code和生产分派使用汇编目标回调，JDK仅作开发参考，没有接入游戏运行。原版静态目标、目标初始化成功、虚目标、整数getter返回及ObjectMethods初始化完成仍未得到直接证明。

## 完整镜像接线

定义库扩至280槽／35模板，保留此前272个隐藏身份及138个普通生成类。类型、方法、字段和运行时容量分别为112233、537421、195328和106347；容量不是实际加载数量。ClassData／失败根新增16格，提供者根62段／50330格，完整快照72段、FRAME1208字节；普通静态根29428格和UFST28354条保持。

全部十三个签名来源含261个完整键：260个ABI1和一个ABI2，341次真实汇编规范化。十二个既有签名机器所有者同步容量，新八键保留在新支持对象内，没有重复链接。MHVD的12,183个原声明、约束、表编号和入口保持，容量及DSPV行同步。

十九个运行时元数据、三十三个消费者及两个Code／支持对象共54组成对汇编、108次ML；常量池ROM另行核对。最终替换53对象、新增两个、保留429个，共484对象。全部55个改变对象及三个保留依赖，共58个对象通过实际PE核对，覆盖字节、重定位、BSS、unwind和命名闭包；没有把484对象全部计作本轮重新物化。202个元数据所有者在实际图中且唯一，运行时DLL和65270项PE导出保持。构建并行不作为游戏内多核优化证据。

沿用已核对的分段读取观察器，每段继续验证已提交、可读、没有guard及总读取预算，未改动游戏Code、Context或Java字段。实际原版入口和观察进程均自然退出70，无超时。当前非初始化来源、机器对象和支持资格已更新；上一轮初始化F/F及更早虚调用资格保留其原范围。

## 下一实际请求

882字节Class的SHA256为 `39895cca34fa2d215ec382fbf1c4787e6d854e19bf86d13f4d7bf925d1e11529`。入口为 `invokeStaticInit(Object,double,double)int`，使用原初始化helper／UID45856；其Code及ClassData helper已在原版闭包中。两个double仍来自局部变量1、3，MemberName位于5，转换／调用／返回位于PC10／13／16；原始参数数3，Java参数槽数5。

现有初始化来源规则已完成这份真实D/D输入的资格核对，非初始化及虚调用规则分别拒绝。尚未为它预留新身份、完成编译接线或执行验证。下一步复用已有后端与汇编分派，验证完整64位值、延迟初始化、初始化失败次序和原版入口，再推进后续实际请求。

回执位于忽略目录 `.boom/lambdaform-static-doubles-v768-a`，包括 `component-audit-a.json`、来源／原生／开发JDK检查、`SignatureSource/qualified-b`、`image-a`、`PE-a`、`run-a`、`frontier-a`、`next-source-b.json`、`support-current-qualification.json`和202所有者的 `context-current/handoff.json`。没有使用账号、Computer Use、JVM回退或OpenGL交付回退，没有执行画面或世界验证。
