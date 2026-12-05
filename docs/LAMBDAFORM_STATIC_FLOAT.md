# DMH 静态调用的浮点参数

后续[浮点初始化入口](LAMBDAFORM_STATIC_INIT_FLOAT.md)已将本页末尾的880字节初始化F/F请求接入482对象镜像，并核对延迟初始化及失败次序。以下保留本阶段的原始验证范围。

原版实际请求的866字节 `LambdaForm$DMH.invokeStatic(Object,float,float)int` 已接入480对象汇编镜像。只读观察确认类型112209已定义、初始化并保存真实LambdaForm4925 ClassData，失败根为0；其余七个新槽本次尚未定义。下一请求为880字节的 `invokeStaticInit(Object,float,float)int`，仍来自原 `ClassDefiner.defineClass`／UID47313／PC57。

严格入口检查通过：System三阶段完成，Main110，自然退出70，无超时，清理7、native error0、退出持有monitor0。完整原版、世界、客户端画面、启动器完整启动闭环和游戏内多核优化尚未完成。

## 浮点参数和原始调用

866字节Class的SHA256为 `5033a0cf6e88f98e87299bf34c40044b9349ab21b6457650d77202659ad7fd7c`。[来源规则](../scripts/derived-lambdaform-static-key-source.py)保留原非初始化helper／UID45855、ClassData helper／UID47111和Code0声明／UID46748。两个float来自Java局部变量1、2，MemberName位于局部变量3；原转换、静态调用和返回分别位于PC8、11、14。

[自研后端](../src/compiler/derived_emit.rs)为独立 `StaticKeySignaturePolymorphic` 增加精确F／D参数，保留原static／native／varargs／PolymorphicSignature声明资格。kind1、kind3及旧mode3没有扩大准入；原返回边界仍是引用、void或精确I，本类入口继续限定I结果。参数按原始位值传递，F使用低32位，D使用完整64位，没有把浮点数值转换为整数参数。

[完整键](../scripts/method-handle-link-static-key-source.py)分别核对原始参数数和Java槽数：F占一槽，J／D占两槽，末尾MemberName占一槽；没有隐式MethodHandle接收者。本份F/F输入两种计数均为3。[共享支持校验](../scripts/derived-static-entry-support-source.py)从原始类型索引独立绑定F109942和D109943，并逐PC核对引用图。入口引用仅局部变量0，调用时局部引用为0、3，操作数引用仅索引2的MemberName；浮点标量和int结果不作为GC根。

参数形状和运行时声明规则一并支持F／D；初始化入口继续分别验证名称和原EnsureInit helper。D的本轮证据来自编译器、独立来源形状和生产汇编分派的受控测试，尚没有把原版D/D隐藏类记为已捕获或执行。

## 验证范围

| 验证 | 结果与范围 |
| --- | --- |
| Rust库 | 本轮287项通过；新增F、D和F/J/D混合参数的局部槽／操作数引用图，以及kind1／kind3拒绝边界 |
| 原866字节来源 | 四组接受／32拒例，包含将F伪装成Object、I、J、D并同步改写完整包和Java槽数的拒例 |
| 原始生成Code | 456项受控ASM，覆盖正负零、无穷、quiet／signaling NaN位值、次正规数、参数顺序、高32位垃圾、Context和pending |
| 新F/F开发JDK对照 | 相同Class的26项检查，验证已初始化目标、quiet NaN载荷、正负零、无穷、次正规数、ClassData、独立身份和异常 |
| 生产签名桥和typed Static | 十五组／40次请求，覆盖F／D原始位值、NaN载荷及实际GC，原生产对象继续使用 |
| 原非初始化J/J路径 | 四组接受／32拒例、440项受控ASM、26项开发JDK回归 |
| 原初始化J/J路径 | 四组接受／32拒例、440项受控ASM、26项开发JDK初始化顺序回归 |
| 原初始化I/I及引用路径 | 来源回归分别四组接受／27拒例和四组接受／24拒例 |
| 独立来源形状 | D/D和F/J/D两个字节码夹具接受，六个错误装载／局部槽拒例；不作为原版Class执行证据 |
| 完整键和内联签名 | 八键／17拒例，以及八个内联键／15拒例 |

汇编执行检查保留signaling NaN原始位；JDK对照仅对quiet NaN载荷作上述断言，没有将signaling NaN位值复制行为写成跨JDK保证。受控Code和生产分派的目标由汇编回调提供，JDK仅作开发参考。原版静态目标、目标初始化成功、虚目标、整数getter返回及ObjectMethods初始化完成仍未得到直接证明。

## 完整镜像和观察

定义库扩至264槽／33模板，保留此前256个隐藏身份及138个普通生成类。类型、方法、字段和运行时容量分别为112217、537389、195312和106331；容量不是实际加载数量。ClassData／失败根新增16格，提供者根60段／50298格，完整快照70段、FRAME1176字节；普通静态根29428格和UFST28354条保持。

全部十一个签名来源含245个完整键：244个ABI1和一个ABI2，309次真实汇编规范化。十个既有签名机器所有者重新绑定容量，新八键留在新支持对象内，没有重复链接。MHVD的12,183个原声明、约束、表编号和入口保持，容量及DSPV行同步。

十九个运行时元数据、三十一个消费者及两个Code／支持对象共52组成对汇编、104次ML；常量池ROM另行核对。最终替换51对象、新增两个、保留427个，共480对象。全部53个改变对象及三个保留依赖通过实际PE核对，覆盖字节、重定位、BSS、unwind和命名闭包；没有把480对象全部计作本轮重新物化。198个元数据所有者在实际图中且唯一，运行时DLL和65270项PE导出保持。构建并行不作为游戏内多核优化证据。

首次观察在读取一个跨内存区域的64字节描述符时失败，调试进程按工具错误退出125，未计作成功观察。修正后的观察按32＋32字节分段，先验证每段已提交、可读且没有guard，再逐段执行原有读取及总预算检查；三个接受和七个拒绝夹具通过。`frontier-b` 使用同一镜像，完整捕获下一请求后自然退出70，仅改动调试寄存器，未写入游戏Code、Context或Java字段。失败尝试和原始回执均保留。

## 下一实际请求

880字节Class的SHA256为 `43acb6b6383eb531fa74cd8c82a84614752d46bcb698e8d8ac40a7a29d95a8f8`。入口为 `invokeStaticInit(Object,float,float)int`，PC1使用原 `internalMemberNameEnsureInit`／UID45856；其Code及ClassData helper均已在原版闭包中。局部变量、原PC和kind2调用形状与本轮F/F路径对应，原始参数数和Java槽数均为3。

当前初始化来源规则已完成这份真实输入的资格核对，非初始化和虚调用规则分别拒绝。尚未为它预留新身份、完成编译接线或执行验证。下一步复用本轮F/D后端与汇编分派，补齐该请求、延迟初始化及错误次序检查，再验证完整原版入口；没有将来源准入记作游戏运行成功。

回执位于忽略目录 `.boom/lambdaform-static-floats-v766-a`，包括 `component-audit-a.json`、287项库测试、来源／原生／开发JDK检查、`SignatureSource/qualified-b`、`image-a`、`PE-a`、`run-a`、失败的 `frontier-a`、成功的 `frontier-b`、`next-source-b.json`、`support-current-qualification.json`和198所有者的 `context-current/handoff.json`。没有使用账号、Computer Use、JVM回退或OpenGL交付回退，没有执行画面或世界验证。
