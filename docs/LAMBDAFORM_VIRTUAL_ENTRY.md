# 原始 DMH 虚调用包装类

最新一轮已将899字节 `invokeVirtual(Object,Object)int` 接入470对象完整汇编镜像。只读观察确认新类型112169已定义、初始化并保存真实 LambdaForm4925 ClassData，失败根为0；其余七个新槽尚未定义。下一停点仍为原 `ClassDefiner.defineClass`／UID47313／PC57，但实际请求已推进到另一份948字节 `invokeStaticInit` Class。Main仍110、自然退出70；完整游戏、画面、世界、启动器完整启动闭环和游戏内多核优化均未完成。

## 不同参数数量的来源规则

[来源器](../scripts/derived-lambdaform-virtual-source.py)按原始局部变量操作数核对MethodHandle、保存的MemberName、接收者和用户参数的完整顺序，从原始指令宽度推导调用、转换和返回PC。[支持段](../scripts/derived-lambdaform-virtual-support-source.py)、[运行时元数据](../scripts/derived-class-runtime-source.py)和[内联签名清单](../scripts/derived-inline-signature-source.py)使用这些事实。准入语法限于2至32个Object参数及int结果；本轮完整证明范围为899及936字节两种真实输入，不宣称其他参数形态已执行验证。

899字节原Class的SHA256为 `065d205fed3cf61f85455224ecc853c954c5947b1e69544de67c1e5c734a261f`。转换、原静态多态调用和返回分别在PC7、10、13；原 `linkToVirtual(Object,MemberName)int` 继续使用kind1及原Code0声明UID46747。八个独立定义新增16个方法和16格ClassData／失败根。旧216个隐藏身份及138个普通生成类保持，隐藏定义库为224槽／28模板。

| 当前验证 | 结果与范围 |
| --- | --- |
| 原899及936字节来源回归 | 每种四组接受／21拒例，原Code、CP、局部变量顺序、参数、ClassData和int引用图均核对 |
| 实际生成汇编与开发JDK对照 | 每种344项受控汇编与22项JDK参考通过；受控回调不作为原版MethodHandle目标执行证据 |
| 内联签名 | 每种八键／15拒例；当前全部205个完整记录为204个ABI1及一个ABI2，真实规范化229次 |
| 完整机器构建 | 47组成对汇编，共94次；直接生成的常量池ROM另行核对。替换46对象、新增两个、保留422个，共470对象 |
| 实际PE与原版入口 | 全部48个新增／替换对象及三个保留依赖完整核对；严格报告通过，System三阶段完成，诊断行0、清理7、native error0、退出持有monitor0，无超时 |

类型、方法、字段和运行时容量现为112177、537309、195272和106291，容量不是已加载数量。提供者根目录为55段／50218格，完整根快照65段，FRAME1096字节。所有六个签名来源均按当前容量核对；上一种kind1内联来源与两种原kind3来源分别保留。MHVD的12,183个声明、约束、表编号和叶入口保持，容量及完整接收者行同步更新。

构建同时修正了父镜像回执超过32 MiB时的工具拒绝。[父级封印](../src/derived_source.rs)改用64 KiB缓冲区流式核对完整SHA256，父回执上限512 MiB；Class和其他输入原有界限保持。分析、编号账本和最终汇编发射均重新核对父级封印。277项Rust库测试通过，包含大回执、尾部篡改、尺寸不符、伪造摘要和超限拒绝。首次旧编译器的失败回执保留。

下一948字节Class的SHA256为 `709120cf3268382bb719141fcef135a814f6bc648b0a4a3c7c8bcaf4577b31cd`，入口为 `invokeStaticInit(Object,Object,Object)int`。它调用原 `internalMemberNameEnsureInit`，再调用 `linkToStatic(Object,Object,MemberName)int`；需要独立保留静态调用与类初始化语义。原版虚目标、整数getter成功返回及ObjectMethods初始化完成仍未证明。

本轮回执在忽略目录 `.boom/lambdaform-virtual-arity-v761-a`，包括新旧来源／汇编／JDK／内联回归、277项Rust库测试、`component-audit-a.json`、`SignatureSource/qualified-b`、`image-a`、`PE-a`、`run-a`、`frontier-a` 和 `next-frontier-a.json`。以下保留936字节输入的先前证明。

## 936字节包装类的先前接线

此前已将原版启动实际请求的936字节 `java/lang/invoke/LambdaForm$DMH` 接入完整汇编镜像。八个独立隐藏身份、16个原始方法及 ClassData 初始化均已完成链接；只读观察确认首个新类型112161已定义、初始化并保存真实 LambdaForm ClassData。

组件的来源检查、344项受控汇编检查、22项开发JDK对照和275项Rust库测试通过。两个Code／支持单元和十九个运行时元数据单元完成42次实际／规范汇编，完整COFF核对通过。

该阶段镜像为468对象，完整链接、50对象实际PE核对及无调试严格入口检查通过。Main仍110、自然退出70；首次kind20仍在 `ClassDefiner.defineClass`／UID47313／PC57，但实际请求已从936字节变成另一份899字节Class。方法位置相同不能当作请求没有推进。完整游戏、世界、客户端画面、启动器完整启动闭环和游戏内多核优化均未完成。

## 原始程序和后端

原 Class 的 SHA256 为 `987d8774229a3eff5f0d1e04496c3173a7ed8faf0fe1919e2ffbe76740bd5678`。完整定义参数来自上一轮只读观察，保留 flags10、initialize1、bootstrap lookup LambdaForm4925 和真实 LambdaForm ClassData。

原 `invokeVirtual(Object,Object,Object)int` 的 PC 为0、1、4、5、6、7、8、11、14。它从第一个参数取得原 `DirectMethodHandle.internalMemberName` 的结果，保存到局部变量3，将另外两个原参数和转换后的 MemberName 传给原 `MethodHandle.linkToVirtual`，最后执行 `ireturn`。没有添加隐式 MethodHandle 接收者、替换成直接目标调用或生成 Code0 的普通方法体。

[来源与身份保留器](../scripts/derived-lambdaform-virtual-source.py)核对整个程序、全部符号操作数和原始定义参数，沿用完整混合身份账本的预留规则。原 helper `internalMemberName`／UID45855 和 `MethodHandles.classData`／UID47111 均已在实际原版Code闭包中提供，本轮保留它们的原始实现。

[Rust字节码后端](../src/compiler/derived_emit.rs)新增 `StaticVirtualSignaturePolymorphic` 绑定，核对原 MethodHandle 声明、static/native/varargs 属性、PolymorphicSignature 注解、调用 opcode、完整签名和独立 kind1 键。普通 Java 业务字节码仍由既有类型验证器和数值发射器产生汇编，保留原PC和GC引用图。当前规则支持精确Object/I参数以及Object、void或精确int结果；其他标量结果继续拒绝。

[虚调用签名来源器](../scripts/method-handle-link-virtual-source.py)通过可逆来源投影复用原静态特殊调用规则。八份完整BSGN键均由实际镜像已有的汇编 canonicalizer 生成，再核对来源。运行时包装入口只传入真实原始参数区和完整kind1键，进入已有 `boom_mhn_intrinsic_signature_invoke`；实际目标仍由独立缓存和上一轮虚分派后端确定。

[ClassData与键支持](../scripts/derived-lambdaform-virtual-support-source.py)产生真实类型、类初始化状态、self-Class字面量、静态字段和失败根，保留 ClassData-before-clinit 协议及 Object 初始化失败状态。[Context边界投影](../scripts/derived-lambdaform-virtual-context-source.py)同时检查 kind 与 pending，保留首次错误跨越 trace 清理，并覆盖新增的虚调用包装入口。

## 验证范围

| 检查 | 实际结果和范围 |
| --- | --- |
| [来源检查](../tests/derived_lambdaform_virtual_source.py) | 四组完整重放、20拒例；覆盖完整原请求、原Code、原helper、八个独立身份、两种历史身份保留、键、参数数目、调用PC和整数GC引用图 |
| [受控原生执行](../tests/derived_lambdaform_virtual_native.py) | 344项；实际生成的entry/body与初始化汇编，受控汇编伙伴验证原参数顺序、局部变量3、kind1键、低32位整数返回、cold ClassData初始化、错误顺序、pending-only和首次错误跨清理保留；没有真实管理堆或GC结论 |
| [开发JDK对照](../tests/derived_lambdaform_virtual_jdk.py) | 22项；实际定义并执行同一份原Class，核对四个加载原Class摘要、两个独立隐藏身份、真实ClassData、Object虚分派／子类覆盖、空接收者、错误MethodHandle参数和原目标异常；JDK只作开发参考 |
| Rust库 | 全部275项通过，其中包含43项字节码发射检查；新增虚调用绑定保持原静态和特殊调用规则 |
| 运行时元数据 | 十九个完整单元按新命名空间生成并成对汇编；旧完整过程文本保持。三处注册器容量EQU会改变机器指令立即数，不能说所有旧指令字节保持 |

已接入身份为 type112161至112168、method537277至537292、field195256至195263。实际镜像容量为 type112169、method537293、field195264、runtime106283；容量不是实际已加载数量。全部208个旧隐藏身份、138个普通生成类及其记录保持。

## 完整镜像和实际观察

隐藏定义库扩至216槽、27模板，HDCP6内核保持原对象。成员目录、BSPC、MHVR、UFST、UAIP、常量池、归档和StackWalker同步更新；UFST保持29428格原静态根，未为新隐藏字段虚授Unsafe权限。新增16格ClassData／失败根完成真实COFF物理核对，提供者根目录变为54段／50202格，完整快照为64段，FRAME为1080字节。

[内联签名来源器](../scripts/derived-inline-signature-source.py)独立核对八个新kind1键及其原调用PC、声明、参数、包装入口和完整存储字节。[边界测试](../tests/derived_inline_signature_source.py)通过15个拒例。所有197个完整签名记录均按当前容量核对，其中196个ABI1、一个ABI2；真实汇编规范化调用共213次。新增键已经包含在原支持对象中，不重复链接该对象。MHVD的12,183个声明、原分派表编号、约束和叶入口保持，仅更新容量头；原分派表完整接收者行扩展到新类型。

本轮复用上轮21对已验证对象，另为25个消费者执行50次汇编。最终替换45对象、新增两个、保留421个，共468对象；PE导出仍为65270项，154624字节汇编运行时DLL保持。50对象PE证据覆盖全部47个新／替换对象和三个保留观察依赖，完整核对字节、重定位、BSS、unwind及命名闭包，不宣称468对象全部重新物化。

无调试运行通过完整原始报告检查：System三个阶段完成、Main110、退出70、kind20、诊断行0、无超时，清理标志7、native error0、退出持有monitor为0。独立观察只改变本项目自有进程的硬件调试寄存器，不写Java对象、Context或代码。

实际类型112161的Class状态为已初始化，Class镜像与LambdaForm4925 ClassData均非空，失败根为0；其余七个槽本次尚未定义。原版虚目标、整数getter成功返回及ObjectMethods初始化完成仍未证明。

下一份899字节Class的SHA256为 `065d205fed3cf61f85455224ecc853c954c5947b1e69544de67c1e5c734a261f`，原入口为 `invokeVirtual(Object,Object)int`，原静态多态调用签名为 `(Object,MemberName)int`。它比本轮包装类少一个用户参数，已保存完整定义参数与Class，需继续扩展对应来源准入和元数据接线。

组件回执保存在忽略目录 `.boom/lambdaform-virtual-entry-v759-a`；完整镜像接线、213次规范化、PE、严格运行及观察回执保存在 `.boom/lambdaform-virtual-integration-v760-a`，主要为 `inline-tests-a`、`SignatureSource/qualified-b`、`consumers-machine-a`、`image-a`、`PE-a`、`run-a`、`frontier-a` 和 `next-frontier-a.json`。失败的空组件 `emit-a`、旧见证路径导致的预检失败及未完成的 `qualified-a` 保留为历史，不作成功证据。全部游戏执行产物均为汇编，不使用账号、Computer Use或JVM回退。
