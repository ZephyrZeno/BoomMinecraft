# DMH 静态调用的 long 参数

后续[浮点静态入口](LAMBDAFORM_STATIC_FLOAT.md)扩展了本页的参数和完整键规则，保留J/J路径回归，并将866字节原版F/F请求接入480对象镜像。

后续[初始化long入口](LAMBDAFORM_STATIC_INIT_LONG.md)已接通本页末尾记录的882字节请求，并完成478对象镜像、严格入口及只读观察验证。以下保留本阶段的原始验证范围和当时停点。

原版实际请求的868字节 `LambdaForm$DMH.invokeStatic(Object,long,long)int` 已接入476对象汇编镜像。只读观察确认类型112193已定义、初始化并保存真实LambdaForm4925 ClassData，失败根为0；其余七个新槽本次尚未定义。首次停止仍在原 `ClassDefiner.defineClass`／UID47313／PC57，但请求已推进到882字节的 `invokeStaticInit(Object,long,long)int`。

严格入口检查通过：System三阶段完成，Main110，自然退出70，无超时，清理7、native error0、退出持有monitor0。完整原版、世界、客户端画面、启动器完整启动闭环和游戏内多核优化尚未完成。

## 原字节码与参数编号

868字节Class的SHA256为 `00a1c06110bb5d3397bdcdb46061207de917aed43d8a25a35b9743cd2ef313a1`。[来源规则](../scripts/derived-lambdaform-static-key-source.py)保留原 `internalMemberName`／UID45855、ClassData helper／UID47111及Code0静态声明／UID46748。该入口使用非初始化helper；隐藏类自身仍按原initialize=1执行ClassData初始化，没有把这两个概念混为一项。

两个long从原Java局部变量1、3装载，各占两个槽；局部变量5保存MemberName。PC10执行原转换，PC13调用原 `linkToStatic(long,long,MemberName)int`，PC16执行ireturn。汇编调用使用两个完整64位值及一个MemberName，共三个QWORD参数；BSGN中的Java参数槽数为5。没有隐式MethodHandle接收者。

自研[Rust后端](../src/compiler/derived_emit.rs)仅为 `StaticKeySignaturePolymorphic` 增加精确J参数，保留原静态native／varargs／PolymorphicSignature声明资格；旧mode3和kind1／kind3没有扩大准入。非I标量结果继续拒绝。翻译器离线生成游戏汇编，游戏执行继续使用汇编。

[支持段](../scripts/derived-lambdaform-static-key-support-source.py)逐PC重算引用图：入口引用仅局部变量0，调用时局部引用为0、5，操作数引用仅索引2的MemberName。两个long的四个Java局部槽及int结果均不作为GC根。该支持段还从原始类型索引独立核对Object、MemberName、I、J、V编号，拒绝内部已自洽、却把J伪装成Object或I的完整键。

## 验证范围

| 验证 | 已核对范围 |
| --- | --- |
| Rust库 | 284项通过，包含category2局部变量及操作数引用图，kind1／kind3的J参数拒绝回归 |
| 原868字节来源 | 四组接受／32拒例，包含两个long的每个局部槽错误入根、原PC清单及独立类型编号校验 |
| 实际生成Code | 440项受控ASM检查，覆盖完整高32位、MIN／MAX、参数顺序、原转换PC、Context、pending及ClassData初始化 |
| 原int初始化路径 | 四组接受／26拒例、440项受控ASM及26项开发JDK对照回归 |
| 独立kind2键 | 八键／17拒例，新增把Java槽数5篡改成原始参数数3、同时更新散列的拒例 |
| 内联签名 | 八键／15拒例，完整来源和存储包重放 |
| 实际签名桥和typed Static | 十一组／26次请求，包含完整J/J参数及真实GC；形似堆地址的long不会保活不可达对象 |
| 开发JDK参考 | 相同Class执行26项检查，覆盖已初始化目标、两个完整64位实参、独立隐藏身份、ClassData、错误参数及目标异常 |

生产签名桥、typed Static及堆／所有者对象保留其实际COFF资格；原生测试的目标由受控汇编回调提供。新JDK对照明确先初始化目标，没有把它写成延迟初始化或初始化失败测试。开发JDK只作对照，没有接入交付运行。原版静态目标、目标初始化成功、虚目标、整数getter返回及ObjectMethods初始化完成仍未得到直接证明。

## 完整接线与恢复验证

定义库扩至248槽／31模板，保留此前240个隐藏身份及138个普通生成类。类型、方法、字段及运行时容量分别为112201、537357、195296和106315；容量不是加载数量。新ClassData／失败根16格已核对，提供者根为58段／50266格，完整快照68段、FRAME1144字节。普通静态根29428格和UFST28354条保持。

全部九个签名来源含229个完整键：228个ABI1和一个ABI2，277次真实汇编规范化。新八键包含在现有支持对象内，没有重复链接。MHVD的12,183个原声明、约束、分派表编号及叶入口保持，容量和DSPV接收者行同步更新。

十九个运行时元数据、二十九个消费者及两个Code／支持对象共50组成对汇编，累计100次ML；常量池ROM另行核对。暂停时最后一个消费者的规范对象为0字节；恢复后复用28对已有验证，并在新路径重建剩余一对，新增两次ML，未重复记录旧执行。类型校验收紧后重新资格核对支持段，完整输出与已编译汇编逐字节相同；原机器对象保留，旧来源收据没有冒充当前校验结果。

最终替换49对象、新增两个、保留425个，共476对象。实际PE核对覆盖全部51个改变对象及三个保留依赖，检查字节、重定位、BSS、unwind和命名闭包；没有把476对象全部计作本轮重新物化。194个元数据所有者在实际图中且唯一，运行时DLL和65270项PE导出保持。旧过程文本保持；三个注册器容量EQU重新汇编，机器立即数相应变化。

## 下一实际请求

882字节Class的SHA256为 `14d18ed4a7608f4c82573b46e96d6a6c9876cdcdba3ee804b44af34f98220a80`。入口为 `invokeStaticInit(Object,long,long)int`，PC1调用原 `internalMemberNameEnsureInit`／UID45856，PC13仍调用相同J/J kind2声明。该helper已在原版Code闭包中；当前初始化来源规则仍拒绝J参数，非初始化规则也拒绝初始化入口名称。

下一步需补齐初始化J/J来源和运行时声明规则，保留原helper、局部变量5、Java槽数5与原始参数数3及逐PC非引用映射，再进行完整镜像和原版入口验证。本轮没有把该请求记作已实现。

回执位于忽略目录 `.boom/lambdaform-static-longs-v764-a`，包括 `component-audit-a.json`、`support-current-qualification.json`、`source-tests-c`、`native-tests-a`、`jdk-tests-b`、`inline-tests-c`、`static-key-source-a`、`static-runtime-native-a`、`SignatureSource/qualified-b`、恢复消费者、`image-a`、`PE-a`、`run-a`、`frontier-a`及下一请求记录。没有使用账号、Computer Use、JVM回退或OpenGL交付回退，没有执行画面或世界验证。
