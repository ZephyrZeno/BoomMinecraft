# DMH 静态初始化的 double 参数

原版实际请求的882字节 `LambdaForm$DMH.invokeStaticInit(Object,double,double)int` 已接入486对象汇编镜像。只读观察确认类型112233已定义、初始化并保存真实LambdaForm4925 ClassData，失败根为0；其余七个新槽本次尚未定义。下一请求为863字节的 `invokeStatic(Object,long)int`，仍来自原 `ClassDefiner.defineClass`／UID47313／PC57。

严格入口检查通过：System三阶段完成，Main110，自然退出70，无超时，清理7、native error0、退出持有monitor0。完整原版、世界、客户端画面、启动器完整启动闭环和游戏内多核优化尚未完成。

## 原初始化调用

882字节Class的SHA256为 `39895cca34fa2d215ec382fbf1c4787e6d854e19bf86d13f4d7bf925d1e11529`。本轮[初始化来源校验](../scripts/derived-lambdaform-static-init-source.py)与[上一轮](LAMBDAFORM_STATIC_DOUBLE.md)保存的完整资格记录一致，保留原 `internalMemberNameEnsureInit`／UID45856、ClassData helper／UID47111和Code0 kind2声明／UID46748。

两个double来自Java局部变量1、3，各占两槽，MemberName位于5。转换、静态调用和返回分别位于PC10、13、16；原始参数数3，Java参数槽数5。完整签名为 `(DDLjava/lang/invoke/MemberName;)I`，没有隐式MethodHandle接收者。入口引用仅局部变量0，调用时局部引用为0、5，操作数引用仅索引2的MemberName；double两半和int结果均不作为GC根。

本轮复用已有Rust后端和交付汇编能力，未改变游戏执行语言。核对全部Rust输入相同，保留287项库测试的原始记录，没有写成重新执行。

## 初始化和位值验证

| 验证 | 结果与范围 |
| --- | --- |
| 原882字节来源 | 四组接受／34拒例，核对原helper、指令、两槽局部变量、引用图和独立类型编号 |
| 新生成Code | 440项受控ASM，检查完整64位、正负零、无穷、quiet／signaling NaN、次正规数、参数顺序、Context和pending |
| 新初始化D/D开发JDK | 相同Class的26项检查，覆盖延迟初始化、只初始化一次、先初始化再调用、目标异常和初始化失败次序 |
| 原非初始化D/D路径 | 保留四组接受／34拒例、456项ASM及26项开发JDK记录，复核其全部输入散列 |
| 既有F/F、J/J、I/I和引用路径 | 保留对应来源、受控ASM和开发JDK资格，逐项复核原输入，不将旧执行写成新执行 |
| 生产签名桥和typed Static | 保留十五组／40次请求资格，包含F／D原始位及真实GC；两份原生产对象在当前图中各出现一次 |
| 完整键和初始化内联签名 | 八键／17拒例，以及八个初始化内联键／15拒例 |

[开发JDK对照](../tests/derived_lambdaform_static_init_jdk.py)核对隐藏类ClassData初始化不会提前初始化目标，首次调用先初始化目标，后续不重复初始化；失败首次抛EIIE，后续抛NCDFE，失败目标不执行。对照中的目标是开发夹具，JDK没有接入游戏运行。[受控ASM](../tests/derived_lambdaform_static_init_native.py)检查signaling NaN原始位；JDK仅对quiet NaN载荷作断言。

原版静态目标、目标初始化成功、虚目标、整数getter返回及ObjectMethods初始化完成仍未得到直接证明。隐藏类已初始化不能替代原版目标已执行的证据。

## 完整镜像

定义库扩至288槽／36模板，保留此前280个隐藏身份及138个普通生成类。类型、方法、字段和运行时容量分别为112241、537437、195336和106355；容量不是实际加载数量。ClassData／失败根新增16格，提供者根63段／50346格，完整快照73段、FRAME1224字节；普通静态根29428格和UFST28354条保持。

十四个签名来源含269个完整键：268个ABI1和一个ABI2，357次真实汇编规范化。十三个既有签名机器所有者同步容量，新八键保留在新支持对象内，没有重复链接。MHVD的12,183个原声明、约束、表编号和入口保持，容量及DSPV行同步。

十九个运行时元数据、三十四个消费者及两个Code／支持对象共55组成对汇编、110次ML；常量池ROM另行核对。替换54对象、新增两个、保留430个，共486对象。全部56个改变对象及三个保留依赖，共59个对象通过实际PE核对，覆盖字节、重定位、BSS、unwind和命名闭包；没有把486对象全部计作本轮重新物化。204个元数据所有者在实际图中且唯一，运行时DLL和65270项PE导出保持。构建并行不作为游戏内多核优化证据。

观察器沿用已核对的分段读取规则与总读取预算，未改动游戏Code、Context或Java字段。实际原版入口和观察进程均自然退出70，无超时。当前初始化来源、机器对象和支持资格已更新；此前非初始化D/D及虚调用资格保留原范围。

## 无窗口辅助进程

[项目约束](../AGENTS.md)记录了用户要求：Python及辅助构建、测试进程以无窗口方式启动，输出写入日志。本轮使用忽略目录中的进程宿主，设置 `CreateNoWindow=true`、`UseShellExecute=false` 和隐藏窗口样式；Python子进程保留调试等原标志并禁止创建控制台。Win32检查确认宿主与测试子进程的控制台句柄均为0，stdout／stderr重定向正常。各构建、验证和启动步骤记录实际进程参数及退出状态。

PowerShell宿主和一次性Python脚本均保留在忽略目录，不提交Git；它们不属于交付的游戏运行时。

## 下一实际请求

863字节Class的SHA256为 `cdf8e125b604872ed347724cc3582077faa1695c5caf238d858707f3e2313dab`。入口为 `invokeStatic(Object,long)int`，保留原非初始化helper／UID45855和kind2 `linkToStatic(long,MemberName)int`。long来自局部变量1，占两槽，MemberName位于3；转换／调用／返回位于PC7／10／13，原始参数数2，Java参数槽数3。

现有来源规则已完成这份真实单个long输入的资格核对，初始化及虚调用规则分别拒绝。尚未为它预留新身份、完成编译接线或执行验证。下一步处理这一真实一元参数形状，验证位值覆盖、参数数和引用图，并继续运行原版入口。

回执位于忽略目录 `.boom/lambdaform-static-init-doubles-v769-a`，包括 `component-audit-a.json`、来源／ASM／JDK检查、`SignatureSource/qualified-b`、`image-a`、`PE-a`、`run-a`、`frontier-a`、`next-source-b.json`、`support-current-qualification.json`、204所有者的 `context-current/handoff.json`及无窗口进程回执。没有使用账号、Computer Use、JVM回退或OpenGL交付回退，没有执行画面或世界验证。
