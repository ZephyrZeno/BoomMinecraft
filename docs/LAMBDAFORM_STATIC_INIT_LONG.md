# DMH 静态初始化的 long 参数

后续[浮点初始化入口](LAMBDAFORM_STATIC_INIT_FLOAT.md)补齐了初始化F／D测试工具，并将880字节初始化F/F请求接入482对象镜像；本页J/J路径通过回归。

后续[浮点静态入口](LAMBDAFORM_STATIC_FLOAT.md)已将本页末尾的866字节F/F请求接入480对象镜像，同时补齐F／D参数规则和生产汇编分派验证。以下保留本阶段的原始验证范围。

原版实际请求的882字节 `LambdaForm$DMH.invokeStaticInit(Object,long,long)int` 已接入478对象汇编镜像。只读观察确认类型112201已定义、初始化并保存真实LambdaForm4925 ClassData，失败根为0；其余七个新槽本次尚未定义。下一请求为866字节的 `invokeStatic(Object,float,float)int`，仍由原 `ClassDefiner.defineClass`／UID47313／PC57触发。

严格入口检查通过：System三阶段完成，Main110，自然退出70，无超时，清理7、native error0、退出持有monitor0。完整原版、世界、客户端画面、启动器完整启动闭环和游戏内多核优化尚未完成。

## 原指令和初始化语义

882字节Class的SHA256为 `14d18ed4a7608f4c82573b46e96d6a6c9876cdcdba3ee804b44af34f98220a80`。[初始化来源规则](../scripts/derived-lambdaform-static-init-source.py)保留PC1的原 `internalMemberNameEnsureInit`／UID45856，没有替换为非初始化helper／UID45855。ClassData初始化仍调用原helper／UID47111；PC13仍使用独立kind2的Code0声明／UID46748。

参数和指令形状复用[非初始化静态入口的类型推导](../scripts/derived-lambdaform-static-key-source.py)，入口名称、helper资格和定义来源继续分别验证。两个long来自Java局部变量1、3，各占两个槽，MemberName位于局部变量5。PC10执行原转换，PC13调用 `linkToStatic(long,long,MemberName)int`，PC16执行ireturn。原始调用参数数为3，Java参数槽数为5；不存在隐式MethodHandle接收者。

[共享支持校验](../scripts/derived-static-entry-support-source.py)从原始类型索引独立核对Object、MemberName、I、V编号，使用J的输入还核对J。旧的四编号非J模型继续通过回归。逐PC重算引用图：入口引用仅局部变量0，调用时局部引用为0、5，操作数引用仅索引2的MemberName；两个long的四个Java局部槽和int结果均不作为GC根。

[初始化支持段](../scripts/derived-lambdaform-static-init-support-source.py)和[非初始化支持段](../scripts/derived-lambdaform-static-key-support-source.py)共用上述检查，保留各自的入口和helper边界。支持回执中的签名分类修正为kind2；实际完整键原本就是kind2，不将这项回执修正计为新增机器能力。

本轮没有修改Rust后端，复用此前已支持精确J参数的自研编译器，核对全部Rust输入相同，并保留284项已通过库测试的原始记录。没有把旧测试写成重新执行。新增游戏执行代码、ClassData初始化和签名调用仍为汇编。

## 验证范围

| 验证 | 已核对范围 |
| --- | --- |
| 新882字节来源 | 四组接受／32拒例，覆盖原helper、每个long局部槽、PC清单、MemberName引用和独立类型编号 |
| 新生成Code | 440项受控ASM，覆盖两个完整64位参数、参数顺序、MIN／MAX、高32位、原转换PC、Context和pending |
| 新开发JDK对照 | 相同Class的26项检查，验证延迟初始化、只初始化一次、初始化先于目标、完整long实参、目标异常、初始化失败后EIIE再NCDFE |
| 原Object/I/I初始化路径 | 四组接受／27拒例、440项受控ASM、26项开发JDK；两个int局部槽分别执行错误入根拒例 |
| 原Object/Object/Object初始化路径 | 四组接受／24拒例、344项受控ASM、26项开发JDK |
| 原非初始化Object/J/J路径 | 四组接受／32拒例、440项受控ASM；八个内联键／15拒例回归 |
| 新kind2键和内联签名 | 八键／17拒例，以及八个内联键／15拒例 |
| 实际生产签名桥和typed Static | 十一组／26次请求，包含完整J/J值和真实GC；形似堆地址的long不会保活不可达对象 |

受控Code和静态分派使用汇编目标回调。JDK只作开发语义对照，没有接入交付运行。原版静态目标、目标初始化成功、虚目标、整数getter返回及ObjectMethods初始化完成仍未得到直接证明。

## 完整镜像接线

定义库扩至256槽／32模板，保留此前248个隐藏身份及138个普通生成类。类型、方法、字段及运行时容量分别为112209、537373、195304和106323；容量不是实际加载数量。ClassData／失败根新增16格，提供者根59段／50282格，完整快照69段、FRAME1160字节。普通静态根29428格和UFST28354条保持。

全部十个签名来源含237个完整键：236个ABI1和一个ABI2，293次真实汇编规范化。九个既有签名机器所有者重新绑定容量，新八键包含在新支持对象内，没有重复链接。MHVD的12,183个原声明、约束、表编号和入口保持，容量及DSPV接收者行同步。

十九个运行时元数据、三十个消费者及两个Code／支持对象共51组成对汇编、102次ML；常量池ROM另行核对。旧过程文本保持；三个注册器的容量EQU重新汇编，机器立即数按新容量变化。构建工具的并行汇编不作为游戏内多核优化证据。

最终替换50对象、新增两个、保留426个，共478对象。实际PE核对覆盖全部52个改变对象及三个保留依赖，检查字节、重定位、BSS、unwind和命名闭包；没有把478对象全部计作本轮重新物化。196个元数据所有者在实际图中且唯一，运行时DLL和65270项PE导出保持。

## 下一实际请求

866字节Class的SHA256为 `5033a0cf6e88f98e87299bf34c40044b9349ab21b6457650d77202659ad7fd7c`。入口为 `invokeStatic(Object,float,float)int`，使用原非初始化helper／UID45855；该helper已在原版Code闭包中。两个float分别来自局部变量1、2，MemberName位于局部变量3，转换、静态调用和返回分别位于PC8、11、14。原始参数数和Java槽数均为3。

当前非初始化来源规则明确拒绝F参数，初始化规则也拒绝该入口名称。下一步需要补齐精确F参数的来源规则、自研后端、完整kind2键和typed汇编分派，保留浮点原始位、标量非引用图及原helper；尚未把这份请求记作已实现。

回执位于忽略目录 `.boom/lambdaform-static-init-longs-v765-a`，包括 `component-audit-a.json`、`source-tests-b`、`native-tests-b`、`jdk-tests-a`、三种已有参数路径回归、`SignatureSource/qualified-b`、`image-a`、`PE-a`、`run-a`、`frontier-a`、`next-source-b.json`和196所有者的 `context-current/handoff.json`。没有使用账号、Computer Use、JVM回退或OpenGL交付回退，没有执行画面或世界验证。
