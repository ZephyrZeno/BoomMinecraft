# DMH 静态调用的单个 float 参数

原版实际请求的863字节 `java/lang/invoke/LambdaForm$DMH.invokeStatic(Object,float)int` 已接入490对象汇编镜像。只读观察确认该隐藏类已定义、初始化并保存真实LambdaForm4925 ClassData，失败根为0；其内部类型ID为112249，原类名不变，其余七个新槽本次尚未定义。

严格入口检查通过：System三阶段完成，Main110，自然退出70，无超时，清理7、native error0、退出持有monitor0。下一实际请求为另一份863字节的 `invokeStatic(Object,double)int`。完整原版、世界、客户端画面、启动器完整启动闭环和游戏内多核优化尚未完成。

## 原调用和单精度位值

当前Class的SHA256为 `c56111e4041b7a6294f325442f15cd62933661158f97897a9de43c30b6d4c478`。[来源校验](../scripts/derived-lambdaform-static-key-source.py)与[上一轮](LAMBDAFORM_STATIC_UNARY_LONG.md)保存的完整资格记录一致，保留原 `internalMemberName`／UID45855、ClassData helper／UID47111和Code0 kind2声明／UID46748。

float来自Java局部变量1，占一槽，MemberName位于2；转换、调用和返回分别位于PC7、10、13。完整签名为 `(FLjava/lang/invoke/MemberName;)I`，原始参数数和Java参数槽数均为2，没有隐式MethodHandle接收者。入口引用仅局部变量0，调用时局部引用为0、2，操作数引用仅索引1的MemberName；float和int结果均不作为GC根。

本轮复用已有Rust后端和汇编分派，核对全部Rust输入相同，保留287项库测试原始资格，没有写成重新执行。

## 执行和参考验证

| 验证 | 结果与范围 |
| --- | --- |
| 当前单float来源 | 四组接受／31拒例，核对原helper、局部变量、引用图、完整键和独立类型编号 |
| 当前生成Code | 568项受控ASM，覆盖八个定义槽的入口和body、低32位、上32位垃圾、正负零、无穷、quiet／signaling NaN、次正规数和异常传播 |
| 当前开发JDK | 相同Class的38项检查，目标预先初始化，覆盖十四个不同浮点位值、两份隐藏身份、ClassData、错误输入和目标异常 |
| 双参数浮点JDK回归 | F/F、D/D各重跑26项，保留原双参数输入范围 |
| 既有单long、双参数及初始化路径 | 保留已验证记录并逐项复核输入散列，没有将旧执行写成新执行 |
| 完整键和内联签名 | 八键／17拒例，以及八个内联键／15拒例 |

[浮点JDK工具](../tests/derived_lambdaform_static_fp_jdk.py)新增单参数目标和精确MethodType，按实际参数数选择调用。单参数遍历成对数据两侧的全部不同值；错误输入不得进入目标，目标异常必须来自真实目标调用。工具保留二元路径并执行回归。JDK只对quiet NaN载荷作断言；signaling NaN原始位由[汇编测试](../tests/derived_lambdaform_static_key_native.py)检查。

受控ASM使用汇编目标回调，JDK仅作开发参考，没有接入游戏运行。生产签名桥和typed Static保留十五组／40次请求资格，两份原对象在当前图中各出现一次。原版静态目标、目标初始化成功、虚目标、整数getter返回及ObjectMethods初始化完成仍未得到直接证明。

## 连续非初始化请求的接线

本次和上一份实际输入都是非初始化请求。旧开发驱动按此前样本的交替顺序切换模式，导致归档和签名检查正确拒绝了错误的初始化模式。现已保留真实非初始化模式，并将重新生成的签名请求、规范化及覆盖清单统一指向新的输出目录；失败输出和原驱动快照保留为诊断记录，没有计作成功。

修正后重新完成归档、签名来源、规范化和全部消费者接线。连续非初始化情形没有更换原helper、改变Java Code、伪造初始化成功或跳过来源检查。

## 完整镜像

定义库扩至304槽／38模板，保留此前296个隐藏身份及138个普通生成类。类型、方法、字段和运行时容量分别为112257、537469、195352和106371；容量不是实际加载数量。ClassData／失败根新增16格，提供者根65段／50378格，完整快照75段、FRAME1256字节；普通静态根29428格和UFST28354条保持。

十六个签名来源含285个完整键：284个ABI1和一个ABI2，389次真实汇编规范化。十五个既有签名机器所有者同步容量，新八键保留在新支持对象内。MHVD的12,183个原声明、约束、表编号和入口保持，容量及DSPV行同步。

十九个运行时元数据、三十六个消费者及两个Code／支持对象共57组成对汇编、114次ML；常量池ROM另行核对。替换56对象、新增两个、保留432个，共490对象。全部58个改变对象及三个保留依赖，共61个对象通过实际PE核对，覆盖字节、重定位、BSS、unwind和命名闭包；没有把490对象全部计作本轮重新物化。208个元数据所有者在实际图中且唯一，运行时DLL和65270项PE导出保持。构建并行不作为游戏内多核优化证据。

辅助进程继续无窗口执行并记录输出和退出状态。观察器保留逐段可读性检查、原读取预算和仅修改调试寄存器的边界；未改动游戏Code、Context或Java字段。原版入口和观察进程均自然退出70，无超时。保留上一轮89.04 GiB清理及当前构建文件散列复核的回执，本轮没有重复计算这次空间回收。

## 下一实际请求

下一Class的SHA256为 `dcceffeeb16cfa15b5e669aa9fdfce18c8ae3ada76b55dd4fbc9e8907cb3c37b`，大小863字节，入口为 `invokeStatic(Object,double)int`。它使用原非初始化helper／UID45855和kind2调用；double位于局部变量1、2，MemberName位于3，转换／调用／返回位于PC7／10／13，原始参数数2，Java参数槽数3。

现有来源规则已完成这份真实单double输入的资格核对，初始化及虚调用规则分别拒绝。尚未预留身份、编译接线或执行。下一步验证这份实际输入的完整64位和category2引用图，继续运行原版入口。

回执位于忽略目录 `.boom/lambdaform-static-unary-float-v771-a`，包含来源／ASM／JDK检查、`fp-regressions-a.json`、`component-audit-a.json`、修正后的 `integration-driver-inverses-c.json`、`SignatureSource/qualified-b`、`image-a`、`PE-a`、`run-a`、`frontier-a`、`next-source-b.json`和208所有者的 `context-current/handoff.json`。一次性PowerShell、Python和诊断输出均保留在忽略目录。没有使用账号、Computer Use、JVM回退或OpenGL交付回退，没有执行画面或世界验证。
