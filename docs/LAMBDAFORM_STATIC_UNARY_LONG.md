# DMH 静态调用的单个 long 参数

原版实际请求的863字节 `java/lang/invoke/LambdaForm$DMH.invokeStatic(Object,long)int` 已接入488对象汇编镜像。只读观察确认该隐藏类已定义、初始化并保存真实LambdaForm4925 ClassData，失败根为0；其内部类型ID为112241，类名保持原样，其余七个新槽本次尚未定义。

严格入口检查通过：System三阶段完成，Main110，自然退出70，无超时，清理7、native error0、退出持有monitor0。下一实际请求为另一份863字节的 `invokeStatic(Object,float)int`。完整原版、世界、客户端画面、启动器完整启动闭环和游戏内多核优化尚未完成。

## 原调用和一元参数

当前Class的SHA256为 `cdf8e125b604872ed347724cc3582077faa1695c5caf238d858707f3e2313dab`。[来源校验](../scripts/derived-lambdaform-static-key-source.py)与[上一轮](LAMBDAFORM_STATIC_INIT_DOUBLE.md)保存的完整资格记录一致，保留原 `internalMemberName`／UID45855、ClassData helper／UID47111和Code0 kind2声明／UID46748。

long来自Java局部变量1，其第二槽为2，MemberName位于3；转换、静态调用和返回分别位于PC7、10、13。原始参数数为2，Java参数槽数为3，完整签名为 `(JLjava/lang/invoke/MemberName;)I`。没有隐式MethodHandle接收者，也没有把唯一的long当作接收者。

入口引用仅局部变量0；调用时局部引用为0、3，操作数引用仅索引1的MemberName。long两半和int结果均不作为GC根。本轮复用已有Rust后端和交付汇编能力，核对全部Rust输入相同，保留287项库测试的原始记录，没有写成重新执行。

## 测试覆盖修正

[受控ASM工具](../tests/derived_lambdaform_static_key_native.py)原先按两元素边界对准备标量输入，只有一个参数时只使用第一元素。本轮让单参数形状遍历两侧全部不同值，补齐负数、最高位、全一、跨32位及高位载荷；双参数形状保持原用例。

[来源测试](../tests/derived_lambdaform_static_key_source.py)原先按参数个数计算错误store局部变量，遇到本次 `astore_3` 时可能生成与原Code相同的负例。现在依据真实opcode选择不同的局部变量，并断言负例确实改变Code。这修正了测试输入，没有放宽来源规则。

[开发JDK对照](../tests/derived_lambdaform_static_key_jdk.py)增加单long目标与对应的精确MethodType，核对完整64位参数、返回值、隐藏身份、ClassData、null／非MethodHandle输入和目标异常。错误输入不得进入目标；双long对照继续执行。

| 验证 | 结果与范围 |
| --- | --- |
| 当前单long来源 | 四组接受／32拒例，含两槽局部变量、MemberName位置、原PC和独立类型编号 |
| 当前生成Code | 472项受控ASM，覆盖八个定义槽的入口和body、完整64位及Context／pending传播 |
| 当前开发JDK | 相同Class的30项检查，目标预先初始化，包含十个单long值、两份隐藏身份和错误输入／异常 |
| 受影响的双参数ASM | J/J、F/F、D/D分别重跑440、456、456项 |
| 受影响的双long开发JDK | 重跑26项，保留双参数输入范围 |
| 非初始化来源回归 | J/J、F/F、D/D均重跑四组接受，分别32、32、34拒例 |
| 初始化来源回归 | 引用、I/I、J/J、F/F、D/D均重跑四组接受，分别24、27、32、32、34拒例 |
| 其他初始化ASM／JDK | 保留既有记录并复核其输入散列，没有将旧执行写成新执行 |
| 完整键和内联签名 | 八键／17拒例，以及八个内联键／15拒例 |

受控ASM使用汇编目标回调，开发JDK只作参考，没有接入游戏运行。生产签名桥和typed Static保留十五组／40次请求资格，原对象在实际图中各出现一次。原版静态目标、目标初始化成功、虚目标、整数getter返回及ObjectMethods初始化完成仍未得到直接证明。

## 完整镜像

定义库扩至296槽／37模板，保留此前288个隐藏身份及138个普通生成类。类型、方法、字段和运行时容量分别为112249、537453、195344和106363；容量不是实际加载数量。ClassData／失败根新增16格，提供者根64段／50362格，完整快照74段、FRAME1240字节；普通静态根29428格和UFST28354条保持。

十五个签名来源含277个完整键：276个ABI1和一个ABI2，373次真实汇编规范化。十四个既有签名机器所有者同步容量，新八键保留在新支持对象内。MHVD的12,183个原声明、约束、表编号和入口保持，容量及DSPV行同步。

十九个运行时元数据、三十五个消费者及两个Code／支持对象共56组成对汇编、112次ML；常量池ROM另行核对。替换55对象、新增两个、保留431个，共488对象。全部57个改变对象及三个保留依赖，共60个对象通过实际PE核对，覆盖字节、重定位、BSS、unwind和命名闭包；没有把488对象全部计作本轮重新物化。206个元数据所有者在实际图中且唯一，运行时DLL和65270项PE导出保持。构建并行不作为游戏内多核优化证据。

辅助进程继续无窗口执行并保存日志和退出记录。观察器保留逐段可读性检查、原读取预算和仅修改调试寄存器的边界；未改动游戏Code、Context或Java字段。原版入口和观察进程均自然退出70，无超时。

## 旧产物清理

根据用户要求，重新生成当前依赖清单并独立核对实际镜像和在建产物后，删除3,529个无引用旧生成文件，释放89.04 GiB。清理当时E盘可用125.57 GiB。清理后逐一复核此前486对象镜像、EXE、DLL及本轮已完成的21组成对汇编，全部散列保持一致。源码、原版输入、世界存档和必要回执保留；PowerShell宿主、删除清单和一次性检查脚本均留在忽略目录。

[项目约束](../AGENTS.md)已记录及时清理和先核对依赖的要求。清理脚本按最新已推送检查点重新计算保护范围，阻止与项目构建同时执行，并按文件删除，不递归清空项目目录。

## 下一实际请求

下一Class的SHA256为 `c56111e4041b7a6294f325442f15cd62933661158f97897a9de43c30b6d4c478`，大小863字节，入口为 `invokeStatic(Object,float)int`。它仍使用原非初始化helper／UID45855和kind2调用；float位于局部变量1，MemberName位于2，转换／调用／返回位于PC7／10／13，原始参数数与Java参数槽数均为2。

现有来源规则已完成这份真实单float输入的资格核对，初始化及虚调用规则分别拒绝。尚未预留身份、编译接线或执行。下一步复用一元参数覆盖规则，补齐浮点JDK对照，再运行完整原版入口。

回执位于忽略目录 `.boom/lambdaform-static-unary-long-v770-a`，包含来源／ASM／JDK检查、三组回归汇总、`component-audit-a.json`、`SignatureSource/qualified-b`、`image-a`、`PE-a`、`run-a`、`frontier-a`、`next-source-b.json`、`support-current-qualification.json`和206所有者的 `context-current/handoff.json`。清理回执位于 `.boom/cleanup-space-20261206-a`。没有使用账号、Computer Use、JVM回退或OpenGL交付回退，没有执行画面或世界验证。
