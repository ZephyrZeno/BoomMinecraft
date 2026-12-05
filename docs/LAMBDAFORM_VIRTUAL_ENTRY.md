# 原始 DMH 虚调用包装类

本轮完成原版启动实际请求的936字节 `java/lang/invoke/LambdaForm$DMH` 的汇编翻译组件，为八个独立隐藏身份生成16个原始方法，保留 ClassData 初始化和完整原始字节码。

组件的来源检查、344项受控汇编检查、22项开发JDK对照和275项Rust库测试通过。两个Code／支持单元和十九个运行时元数据单元完成42次实际／规范汇编，完整COFF核对通过。

这些产物尚未接入完整原版镜像。当前实际原版仍为上一轮466对象，Main110，首次kind20仍在 `ClassDefiner.defineClass`／UID47313／PC57。完整游戏、世界、客户端画面、启动器完整启动闭环和游戏内多核优化均未完成。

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

组件为新身份预留 type112161至112168、method537277至537292、field195256至195263。拟议容量为 type112169、method537293、field195264、runtime106283；这不是实际已加载数量。全部208个旧隐藏身份、138个普通生成类及其记录保持。

新增ClassData／失败根为16格，仍需接入实际完整根快照。完整镜像还需同步隐藏定义库、成员和签名目录、常量池、归档、StackWalker及上一轮MHVD虚分派目录的容量，随后进行完整链接、实际PE核对和原版入口复测。新包装类定义成功与原版虚目标实际执行尚未证明。

本地回执保存在忽略目录 `.boom/lambdaform-virtual-entry-v759-a`：`compiler-build-a.json`、`source-preparation-a.json`、`emit-b`、`code-machine-a`、`runtime-source-a`、`runtime-machine-a`、`source-tests-a`、`native-tests-a`、`jdk-tests-a` 和 `cargo-tests-a.log`。失败的空 `emit-a` 不作为成功证据。全部游戏执行产物均为汇编，不使用账号、Computer Use或JVM回退。
