# 捕获 Classfile 到 Context32 汇编

`compiler::derived_emit::emit` 把锁定的派生 Classfile 交给现有自研符号验证器和
numeric 汇编后端。它使用显式的稀疏类型与成员绑定，不重新排序原版 Catalog，
不把缺失的 Java 或 native 实现替换成成功桩。

来源入口与编号账本见 [DERIVED_CLASS_SOURCE.md](DERIVED_CLASS_SOURCE.md)。
实际定义协议见 [HIDDEN_CLASS_DEFINITION.md](HIDDEN_CLASS_DEFINITION.md)。

## 已验证的真实输入

原版运行路径生成的 `java/lang/invoke/LambdaForm$MH` 为 825 字节。
其 `invoke` 有 25 字节 Code、15 条原始指令，`<clinit>` 有 12 字节 Code、5 条指令。
编译器已为八个独立定义发射 16 个方法，保留每条原始 PC 与引用映射。
八个 TypeID 为 111815–111822；方法 UID 为 536447–536462。
这些编号来自当前镜像的显式追加预留，不是其他镜像的固定编号规则。

每份 Code 使用自己的 Class、静态字段和初始化描述符。自身 Class 常量通过规范
JCLS 镜像提供者加载；原始 `MethodHandles.classData` 继续调用已提供的 Java 方法。
`invokeBasic` 常量池调用使用明确的 mode2 Site64 和现有汇编前端，
不会直接调用原始 Code0 声明。

Context32 初始化调用沿用原批量编译器的 ABI 适配规则。`<clinit>` 的初始化描述符
调用其方法体入口；普通静态方法入口仍先确保自身类已初始化。
最终字段只能由所属初始化器写入。类型、成员、来源、字段偏移或加载器域不匹配会拒绝发射。

## 成员元数据

`scripts/derived-class-members-source.py` 从原始 Classfile 的声明顺序、签名和属性产生
NMTH 方法行、MHRM 类及成员区间、方法事实和 MHCT 可调用行。
原目录与旧数组编号保留；稀疏区间的空洞明确不可用。
`<clinit>` 不加入普通反射方法及可调用目录。

运行时目录必须同步更新完整维度。类型数、字段数、UTF-16 名字长度、页数以及方法容量
分别有守卫；扩大一个表不代表其他消费者已经兼容。新增类型的密集索引必须追加对应记录，
不能只改表头或放宽校验。

## 隐藏类支持段 API

`scripts/derived-hidden-support-source.py` 提供纯函数
`definition_assembly(namespace, compiler_slots, epoch, token, root_symbol)`。
`namespace.slots` 预留每个定义的类型、方法和字段身份；`compiler_slots` 可为编译器的
slot 列表或含 `slots` 的模型。每个 slot 保留实际 `definition`、`methods`、
`call_sites`、`static_symbol`、`class_literal_symbol` 和 `initializer_body`，
并附上该 slot 实际 emission JSON 中的 `bindings`。调用方负责锁定并验证这些来源。

API 按方法名称找到唯一 `<clinit>`，调用其真实 body；按实际调用站点模型生成
mode2 Site64，不固定常量池编号，也不替换编译器发射的 Java 方法代码。
目前仅接受 bootstrap/java.base、flags10、LambdaForm ClassData、零实例字段、
一个静态 `_D_0` 引用以及 Object 参数和返回值的已验证域。加载器、成员、Code 哈希、
绑定、原始 PC 或调用形状不一致时拒绝；未知形状需要独立扩展。

输出包含 SALC2、TYPE、空实例布局、self Class literal、调用站点，以及每个定义连续的
静态值和初始化失败根两个 cell。调用方必须注册整个根区，并在初始化前设置真实
`Class.classData`；此函数不注册运行时身份或授权。825 字节与两份不同的 966 字节
实际模板已重放，三个完整支持段分别与既有汇编逐字节相同。

`definition_assembly_dmh` 是独立的 `lambdaform-dmh-static` 编译域：保留真实
`invokeStatic(Object,Object,I)Object`，从实际 CP 绑定生成 mode3 Site64。
user 参数包含 Object 与精确 I；同时接受原描述符的 `V` 返回，Site64 返回 TypeID 为 109944，
不向字节码操作数栈压入返回值。末尾 MemberName 保留在 raw argv 中，不计入 user 参数，
也不增加隐式 MethodHandle receiver。命名空间的 `profile` 仍描述镜像生命周期，
不能将它当作编译域或据此自动放宽旧入口。

对应的 `Binding::StaticSignaturePolymorphic` 只接受原 `invokestatic`、static/native/varargs
声明和原 PolymorphicSignature 注解，并锁定具体描述符、opcode、mode 与外部符号。
当前发射域为引用／精确 I 参数及引用或 Void 返回，要求原末尾 MemberName；不为 Code0 声明生成方法体。
I 局部变量继续使用原 I32 后端并排除在引用映射之外。静态 sigpoly 提供者、元数据和实际执行
分别验收。旧四套 MH 模板的 32 个定义、64 个方法整份 ASM 已在扩展后重放一致。

`tests/derived_hidden_support_source.py` 接受显式锁定的 namespace、compiler model 与
既有 ASM case manifest，重放完整支持段，并用实际 Void 模型验证返回 TypeID、I 参数、
末尾 MemberName、mode3 和提供者边界。它不构建、加载 DLL 或执行 Java。

`StaticSpecialSignaturePolymorphic` 与 `definition_assembly_dmh_special` 使用独立
`lambdaform-dmh-special` 来源域。原 CP 仍为 `invokestatic linkToSpecial`，raw argv
保留真实 receiver、精确 I 参数与末尾 MemberName；不添加隐式 MethodHandle receiver。
支持段直接消费独立来源 API 验证的完整 kind3 BSGN key，仅生成 `LEA R8` 和跳转
signature bridge 的 wrapper，不生成 Site64、Pool、Code0 方法体或新内核。
此来源域另接受精确 `I` 返回（TypeID 109940），按原 `IRETURN` 传递未装箱整数，
结果不进入 oop 引用映射；不将 Z/B/C/S 或其他标量描述符一并准入。
Static 和 delegate 来源域的既有结果接受条件保持独立。
普通目标、既有 receiver、初始化与 GC 语义由原 Special 后端独立验收。
`tests/derived_hidden_special_support_source.py` 对锁定真实模型核完整 key 和原 wrapper
逐字节一致，并拒绝错误模式、参数、域和来源 epoch；旧模式的完整 ASM 另行重放。

`NormalVirtual` 绑定原普通 `invokevirtual` 的完整既有 dispatcher，允许原声明为抽象，
但不将抽象 UID 当作可调用方法体。它要求所有 concrete target 的 entry/body 来源与完整分派合同，
并保留 receiver 检查。`lambdaform-mh-delegate` 使用这一绑定和原有
`SignaturePolymorphic` 的 I/V 发射能力：`getTarget()` 仍按 override 分派，
`invokeBasic` 的 mode2 raw argv 仍包含原 MH receiver；无额外 receiver 或末尾 MemberName。
新 `definition_assembly_mh_delegate` 与对应纯来源测试核对该独立编译域，
旧引用、静态与 Special 模板的 Code/support 完整输出继续重放。

`LinkPlan.retained_arrays` 可显式绑定已有的一维引用数组，不分配新数组身份，也不伪造数组
Classfile 或固定 LOUT。每行含 `descriptor`、`runtime_type_id`、`component_type_id`、
`source_proof`（标准锁定 Artifact）和指向证明行的 JSON `metadata_pointer`。
编译器核原组件 Class、来源 epoch、bootstrap/java.base、kind2/shift3 与 TypeDesc 符号，
将数组表示为原稳定的 MetadataReference；类型检查、数组长度与 `aaload` 复用现有通用后端。
空映射保持旧行为；未绑定数组、原始类型数组和多维数组仍明确拒绝。

`definition_assembly_mh_spread` 是独立的引用 spread 编译域，保留原
`checkSpreadArgument(Object,int)` 普通静态 entry/body、Object[] 映射和实际 mode2 调用点。
它不放宽旧 `definition_assembly` 的单一 ClassData 普通静态绑定限制。
`tests/derived_hidden_spread_support_source.py` 用显式来源输入核数组证明、原调用与支持段，
并拒绝缺失／错配的数组身份、普通调用、PC 和签名。实际当前 Object[] 成功分支的来源已核；
同一原 helper 的其他数组分支仍有独立 native 待实现，不能据此宣称其所有控制流已闭合。

`analyze_captured_named` 是另一个显式来源入口，保留原 Classfile 名与 defineClass0
实际传入的 binary name。命名来源必须锁定捕获、父图、宿主、flags3 和原始 Classfile；
当前接受宿主名加 `$$` 与未加包名前缀的原名这一已核来源域。旧 `analyze_captured`
继续要求原 Classfile 与 lookup 宿主同包。模板键包含新的命名来源，发射入口使用同一来源
重新解析；不改写原 Classfile 的 this_class、常量池或 Code。

`ExactSignaturePolymorphic` 单独绑定原 MethodHandle.invokeExact 的 native/varargs
与 PolymorphicSignature 声明、`invokevirtual` 和 mode1。raw argv 保留 MH receiver，
完整参数描述符继续区分 Object 与原 Object[]；不把它改标为 invokeBasic mode2，
也不为 Code0 声明生成方法体。非 bootstrap 定义引用原 bootstrap 数组时，
另须提供锁定本次捕获、宿主、initiating loader/module 和原数组来源的 `loader_resolution`。

`definition_assembly_injected_invoker` 消费独立的 `caller-sensitive-injected-invoker`
定义域，支持两个原静态 entry、零字段、无 clinit 的实际 InjectedInvoker 结构。
每个定义有独立 Descriptor64 ABI2，初始 state0、initializer=NULL、cause-root=NULL；
原 ensure32 的 NULL-initializer 分支直接发布 state2，不执行 Java 或失败桥。
因此本支持段不生成 D0、空初始化函数或 static/failure 根银行。
ClassData 为 lookup Class、保护域继承及发布过程由 native 定义事务独立验收。
`tests/derived_hidden_injected_invoker_support_source.py` 核对命名、域、NoWork、精确数组
与 mode1 来源；旧 LF、static、Special 和 spread 支持输出另行完整重放。

`definition_assembly_mh_mixed` 是独立的编译支持域：普通 LF `invoke` 与原
`invokeBasic` 允许 Object／精确 I 参数、Object 返回，保留 mode2 的隐式 MH receiver。
它调用现有 I32 数字后端；I 局部变量和实参不进入 oop 引用映射，返回引用仍须保留。
当前最多 31 个 user 参数，以满足含 MH 的 32 个 raw 槽限制；Z/B/C/S/J/F/D、
MemberName 尾参和非 Object 结果不随此域准入。旧 reference-only 支持入口保持原检查。
Basic mode2 调用点也允许零个 user 参数，此时原始描述符是
`()Ljava/lang/Object;`，raw argv 仍只有真实 MH receiver，一个槽；不补造 Object 参数。
此规则只用于调用点，静态 LF 入口与 DMH 描述符仍保留原非空参数限制。
`tests/derived_hidden_basic_zero_support_source.py` 绑定实际捕获的 Classfile、原 CP/PC
和编译模型，核对空用户向量、单 receiver、Site64 及类型／返回值拒绝边界。
metadata 的 `lambdaform-mh` 已按原描述符映射 I，本编译域与其生命周期配置分开，
无需为某一条描述符添加 metadata 白名单或新的运行时内核。
`tests/derived_hidden_mixed_support_source.py` 使用实际模型和其他泛型 Object/I 形状，
核对完整 Site64、原 Species_LL 引用字段、精确 I、返回引用及拒绝边界。

`definition_assembly_mh_static_entry` 使用显式 `lambdaform-mh-static-entry`
域，从编译模型与预留声明中匹配唯一非特殊静态入口，不按方法名或方法数组位置选择。
入口及原 `invokeBasic` 继续限定为通用 Object／精确 I 参数到 Object 结果；
旧 reference-only、mixed、delegate、DMH 和 InjectedInvoker 域保持各自检查。
该域核对原 entry ordinal0、clinit ordinal1 及普通 JVM 方法名字符边界，
并可引用有原始来源证明的单维 Object[]，不为数组建立普通 Classfile 或新身份。

引用数组写入沿用数字后端已有的 `aastore` 类型验证、引用映射和
`boom_covariant_array` 操作 2；空引用、索引、实际元素类型及异常由原数组服务处理。
编译器测试核对数组与待写引用进入根映射、整数索引不进入根映射、原 PC 写入
Context32，并拒绝非数组 receiver、引用索引和整数值。真实执行范围由当前镜像和
独立 native 收据报告，不把静态发射结果当作该 Java 方法已执行。

`caller-captured-reference-lambda` 是独立的实例捕获来源域，不沿用 LF 静态入口或
InjectedInvoker 的字段、ClassData 和初始化假设。当前实际来源是应用加载器中的
`PrivilegedAction` 实现：两个 private final 引用字段、原 private 构造器及 public
`run`，没有 `<clinit>`、`_D_0` 或额外捕获工厂。每份定义保留独立 Class、方法与字段
ID；LOUT 为 16 字节、两个连续引用槽，初始化描述符初始 state0、initializer=NULL。
Object 超类须先就绪；该前提由定义事务的来源合同另行核验，不以预置新类 state2 代替。

`OwnInstanceField` 明确表示新定义自身声明的字段，不把捕获类冒充原始归档 Class。
绑定锁定完整预留 slot、原字段 ordinal/name/descriptor/access、FieldID、偏移、宽度
及完整 LOUT；校验 payload 边界、字段不重叠与引用前缀，final 写入只允许原构造器。
`NormalConstructor` 则绑定有原始 Classfile、Code 和真实已提供 entry/body 的 public
构造器；以原 `invokespecial` 和包含 receiver 的签名交给既有未初始化对象验证器。
当前调用真实 `Object.<init>` 入口，未添加替代空体，也未修改数字后端算法。

原 `run` 仍直接调用已提供的 `ServiceLoader.load(Class,ClassLoader)` 静态入口，
保留其类初始化 wrapper 和 `CallerSensitive` Frame8。新构造器／run 的原 Frame5／4
不增加 Hidden、ForceInline 或忽略标志；Java caller 是新定义自己的 Class。
宿主 52041 的 nest/private access 别名、继承的 loader/module/保护域与该 caller 身份
分别记录，不能用访问别名替换 `Reflection.getCallerClass` 的结果。

`definition_assembly_captured_reference_lambda(namespace, carrier, epoch, token, root_symbol)`
保留同样的五参调用接口；本域不定义或引用 `root_symbol`，不增加静态／失败根银行。
它只投影有来源的 TYPE、LOUT、NoWork 初始化描述符和 Class/Code SHA 绑定。
原 ctor/run 的汇编由编译器提供，FieldMap、接口表追加、构造器目录与运行时符号解析
由相应 metadata/native 组件独立验证；有构造器目录不等于 `findConstructor` 已能执行。
正式支持测试使用显式 namespace/carrier 路径，拒绝布局、字段身份、调用来源、Frame
以及 ClassData/初始化域错配，不依赖固定开发目录。

## 验证边界

来源入口原有 14 项 Rust 测试和成员来源工具原有 15 项测试保留既有验收。
发射器现有 38 项 Rust 测试与来源入口既有 17 项测试保留验证，包含 Void 不产生栈值、精确 I 的原 `IRETURN`、错误 `areturn` 拒绝、未实现的标量返回拒绝、独立 Special key 来源、抽象普通 virtual 的完整 dispatcher 绑定、原数组身份／元数据／索引类型边界、显式命名／Exact来源、既有 I 输入到引用返回的根映射及源命名静态入口的 `aastore`。实例捕获新增验证覆盖真实原构造器调用、未初始化 receiver、final 写入范围、完整字段布局／引用前缀与来源身份拒绝。
支持源另保留旧十套实际模型的完整输出，并有 spread 来源的 23 项正例／拒绝检查；
旧十五套模板的 120 个定义、240 个方法的完整 ASM 已用冻结编译工具重放不变；
新静态入口域另有 33 项支持源检查，包含原 PC28/33 引用映射、名称／ordinal 边界和旧域拒绝。
本批增加静态入口支持来源与测试，未修改 Rust 数字发射算法。
实例捕获域另有 39 项支持源检查；新薄绑定的 38 项发射器测试已通过。
旧 18 套模板、144 份定义、288 个方法及完整支持 ASM 经新编译工具重放后逐字节相同；
旧支持 API 的完整源文件仍是新增函数之前的原字节前缀。
实际新八份定义只证明原 15 字节构造器与 12 字节 `run` 的类型化汇编已生成，
构造器符号解析、真实调用、接口执行和调用者类结果仍由整图/native 证据单独报告。
八份实际汇编已由冻结的编译工具重放并逐字节比较；代码单元和三个成员数据单元
分别通过两次独立 ML64 及完整 COFF 比较，包含符号、重定位和展开信息。

隐藏类内核另有 21 组、39 次原生请求验证，覆盖独立身份、初始化顺序、并发和实际回收。
其中初始化回调是受控夹具；真实 Java 初始化是否完成由整镜像执行单独报告。
上述测试不代表完整 Minecraft、任意运行中 Classfile、弱类卸载或玩家启动流程已经完成。
启动器仍须在最终启动流程中自动完成输入准备、翻译、构建及启动，不向玩家提供编译按钮。

## 原版实际执行检查点

310 对象镜像已在实际原版路径成功定义并初始化第一份 825 字节隐藏类。
只读捕获核对其规范 Class 的 TypeID 为 111815，SALC2 状态为已初始化，
真实 `Class.classData` 与原始 `<clinit>` 写入的静态 `_D_0` 指向同一非空对象，
初始化失败根为零。这证明原始 12 字节初始化方法已经执行；
25 字节 `invoke` 方法是否已经调用没有单独计作验证。

后续原版又生成了同名但内容不同的 966 字节 Classfile。
它有三个 Object 参数、两个 `invokeBasic` 调用点和不同的原始常量池索引，
由现有严格单模板服务在预留新身份之前拒绝。
原始新字节已保存，后续通过多个模板的来源准入继续扩展，不修改长度守卫来接收任意类。

该次整图仍退出 70，严格资源清理检查失败，保留一个持有的监视器；
Main 类初始化、客户端窗口和世界未完成。已通过的首次隐藏类初始化与整图未通过状态分别记录。
