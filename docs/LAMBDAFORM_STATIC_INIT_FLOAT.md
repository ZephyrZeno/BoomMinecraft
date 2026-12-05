# DMH 静态初始化的浮点参数

原版实际请求的880字节 `LambdaForm$DMH.invokeStaticInit(Object,float,float)int` 已接入482对象汇编镜像。只读观察确认类型112217已定义、初始化并保存真实LambdaForm4925 ClassData，失败根为0；其余七个新槽本次尚未定义。下一请求为868字节的 `invokeStatic(Object,double,double)int`，仍来自原 `ClassDefiner.defineClass`／UID47313／PC57。

严格入口检查通过：System三阶段完成，Main110，自然退出70，无超时，清理7、native error0、退出持有monitor0。完整原版、世界、客户端画面、启动器完整启动闭环和游戏内多核优化尚未完成。

## 原初始化调用和浮点位值

880字节Class的SHA256为 `43acb6b6383eb531fa74cd8c82a84614752d46bcb698e8d8ac40a7a29d95a8f8`。本轮复核的[初始化来源](../scripts/derived-lambdaform-static-init-source.py)与此前保存的完整资格记录一致，保留原 `internalMemberNameEnsureInit`／UID45856、ClassData helper／UID47111和Code0 kind2声明／UID46748。

两个float来自Java局部变量1、2，MemberName位于局部变量3；转换、静态调用和返回分别位于PC8、11、14。原始调用参数数和Java槽数均为3，没有隐式MethodHandle接收者。F参数使用低32位，D参数使用完整64位；F占一槽，J／D占两槽。

本轮没有修改Rust后端和交付汇编分派，复用此前F／D能力，核对全部Rust输入相同，并保留287项库测试的原始记录，没有将旧测试写成重新执行。[共享支持检查](../scripts/derived-static-entry-support-source.py)独立核对原类型编号和每个原PC的引用图：入口引用仅局部变量0，调用时局部引用为0、3，操作数引用仅索引2的MemberName；浮点标量和int结果不作为GC根。

## 初始化验证

[受控汇编测试](../tests/derived_lambdaform_static_init_native.py)补齐F／D位宽和浮点边界输入，保留原helper及错误PC。[开发JDK对照](../tests/derived_lambdaform_static_init_jdk.py)增加浮点目标和失败目标，分别核对隐藏类ClassData初始化与实际目标初始化：创建隐藏类、读取ClassData不会提前初始化目标，第一次调用先初始化目标再进入目标，后续调用不重复初始化。初始化失败先抛EIIE，后续调用抛NCDFE，失败目标不执行。

| 验证 | 结果与范围 |
| --- | --- |
| 原880字节来源 | 四组接受／32拒例，保留原helper、指令、引用图和独立类型编号 |
| 新生成Code | 456项受控ASM，覆盖正负零、无穷、quiet／signaling NaN位值、次正规数、高32位垃圾、参数顺序、Context和pending |
| 新初始化F/F开发JDK | 相同Class的26项检查，覆盖延迟初始化、只初始化一次、先初始化再调用、quiet NaN载荷、目标异常及初始化失败次序 |
| 原非初始化F/F路径 | 四组接受／32拒例、456项受控ASM、26项开发JDK回归 |
| 原初始化J/J及I/I路径 | 各440项受控ASM及26项开发JDK回归；既有来源记录分别32及27拒例，原输入散列复核一致 |
| 原初始化引用路径 | 344项受控ASM及26项开发JDK回归；既有来源记录24拒例，原输入散列复核一致 |
| 生产签名桥和typed Static | 十五组／40次请求，含F／D原始位及真实GC，原生产对象继续使用 |
| 完整键和内联签名 | 八键／17拒例，以及八个内联键／15拒例 |

ASM测试检查signaling NaN位值传递；JDK对照仅对quiet NaN载荷作断言。受控Code和生产分派使用汇编目标回调，JDK仅作开发参考，没有接入游戏运行。原版静态目标、目标初始化成功、虚目标、整数getter返回及ObjectMethods初始化完成仍未得到直接证明。

## 完整镜像接线

定义库扩至272槽／34模板，保留此前264个隐藏身份及138个普通生成类。类型、方法、字段和运行时容量分别为112225、537405、195320和106339；容量不是实际加载数量。ClassData／失败根新增16格，提供者根61段／50314格，完整快照71段、FRAME1192字节；普通静态根29428格和UFST28354条保持。

全部十二个签名来源含253个完整键：252个ABI1和一个ABI2，325次真实汇编规范化。十一个既有签名机器所有者同步容量，新八键保留在新支持对象内，没有重复链接。MHVD的12,183个原声明、约束、表编号和入口保持，容量及DSPV行同步。

十九个运行时元数据、三十二个消费者及两个Code／支持对象共53组成对汇编、106次ML；常量池ROM另行核对。最终替换52对象、新增两个、保留428个，共482对象。全部54个改变对象及三个保留依赖通过实际PE核对，覆盖字节、重定位、BSS、unwind和命名闭包；没有把482对象全部计作本轮重新物化。200个元数据所有者在实际图中且唯一，运行时DLL和65270项PE导出保持。构建并行不作为游戏内多核优化证据。

本轮沿用已核对的分段读取观察器，每段继续验证已提交、可读、没有guard及总读取预算，未改动游戏Code、Context或Java字段。实际原版入口和观察进程均自然退出70，无超时。

## 下一实际请求

868字节Class的SHA256为 `2a0ed419c5408f709a624d2ea1d4ae7fd8e705f433444a09e0a89c587aa29830`。入口为 `invokeStatic(Object,double,double)int`，使用原非初始化helper／UID45855；其Code及ClassData helper均已在原版闭包中。两个double来自局部变量1、3，各占两个Java槽，MemberName位于局部变量5；转换、调用和返回位于PC10、13、16。原始参数数为3，Java参数槽数为5。

现有非初始化来源规则已完成这份真实D/D输入的资格核对；初始化及虚调用规则分别拒绝。尚未为它预留新身份、完成编译接线或执行验证。下一步复用F／D后端与汇编分派，核对完整64位值、NaN载荷、正负零、category2引用图和完整原版入口；没有把来源准入记作游戏运行成功。

回执位于忽略目录 `.boom/lambdaform-static-init-floats-v767-a`，包括 `component-audit-a.json`、来源／原生／开发JDK检查、`SignatureSource/qualified-b`、`image-a`、`PE-a`、`run-a`、`frontier-a`、`next-source-b.json`、`support-current-qualification.json`和200所有者的 `context-current/handoff.json`。没有使用账号、Computer Use、JVM回退或OpenGL交付回退，没有执行画面或世界验证。
