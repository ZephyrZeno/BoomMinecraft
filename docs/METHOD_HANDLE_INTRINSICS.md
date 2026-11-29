# 签名多态链接与汇编调用组件

当前实现为 Java 字节码到汇编后端补充 `MethodHandle.linkTo*` 的特殊签名域。它使用正常的原版 `MemberName`、`MethodType` 和零字段 `ResolvedMethodName`（RMN）对象，不为特殊签名伪造普通 MethodUID 或 NMTH144 行。原声明仍是原来的 Code0、忽略执行的 native Frame；真正的目标身份按 intrinsic 种类、规范基本签名、来源 epoch 和加载器命名空间区分。

已实现的组件包括特殊签名解析、独立缓存、VMInfo，以及 Static／构造器 Special 的类型化汇编分派。编译器和 LambdaForm 的实际调用接线仍未完成。解析成功、组件调用成功、完整原版启动是分别记录的范围。

## 缓存及对象生命周期

[汇编缓存](../native/kernels/mhn_intrinsic_owner.asm.inc)提供独立 MHIO192 owner 和最多 1,024 个 Record1152。记录只存 ID、规范签名字节、来源、原声明 provenance UID 和真实汇编入口地址，不存 Java oop。旧 Record128、4,096 个旧记录和 8,192 个已注册根单元保持原样。

一个旧 MHRO PREPARING scratch token 保留正常的 `Object[2048]`。数组的每两个单元分别保留一个正常 RMN 和规范的持有类 Class 镜像。新 owner 自打开到关闭持有一个旧 owner admission，防止旧 owner 提前释放根。数组延迟创建，分配及 Java 回调在锁外进行；正常对象的分配与强根提交之间没有 Java 回调。竞争的同签名请求复用唯一记录。

实际入口顺序为 `old.open → intrinsic.open → Java 工作 → 原有 worker／监视器静止检查 → intrinsic.close → old.close`。busy 或验证失败时保留根。关闭成功时先释放容器 token，再释放旧 owner admission。没有新增注册根跨度，也没有借此实现并发回收、类卸载或跨镜像复用。

MHIP192 只读池绑定原有 MHRM／JCLS／RTYP、BSPC128、Object[] 类型和五个声明来源。当前只有 Static 和 Special 两个 handler 非零；其余种类明确拒绝。最大允许分派参数数为 32，包含尾部 MemberName；[纯签名规范化内核](METHOD_HANDLE_BASIC_SIGNATURE.md)的 255 参数槽范围不变。

## 解析与 VMInfo

[解析器](../native/providers/mhn_intrinsic_resolve.asm.inc)先以只读检查区分真正的 MethodHandle 持有类与 `linkTo*` 名称。普通方法、字段和既有构造器请求委托给原有 handler。解析保留原始 Class／MethodType 身份、调用者访问检查和加载器约束，随后调用 BSPC128 生成规范签名。只有缓存允许的真实 handler／签名才能发布。

发布只写 `clazz`、`method`、`flags = 0x06011118`，保留 Java 已有的 `name`、`type` 和 `resolution`。RMN 使用正常原版布局分配；不初始化目标持有类。已有记录查询受 owner admission 保护。VMInfo 保持原版顺序：新的 `Object[2]`，初始化并分配新的 `Long(-2)`，第二个数组元素为传入的同一 MemberName。临时 scratch 根和两个 owner lease 均在成功、pending 或失败路径释放。

对应的持久源 API 为 [owner renderer](../scripts/method-handle-intrinsic-owner-source.py) 和 [resolver renderer](../scripts/method-handle-intrinsic-resolve-source.py)。它们生成源及只读元数据，不把源码投影记作原生执行成功。

## 类型化分派边界

原生接口为 `boom_mhn_intrinsic_invoke(Context32, rawQWORDargv, intrinsicRMN)`，经缓存查询调用 Record1152 中的真实入口。Static 使用[普通 Java 入口目录](METHOD_HANDLE_CALL_TARGETS.md)中的原 `boom_mUID`，保留其类初始化包装，不能直接跳到 `_body`。Special 使用既有 RTCN／NIVK／CINV 的原构造器入口和已经分配的 receiver，不重复分配、不装箱、不做反射异常包装。

分派比较真实目标的原始基本签名，保留 L／I／J／F／D 的原始值、pending Context 和引用类型检查。引用参数通过实际 scratch 根保留；返回引用也在释放临时资源之前取得根。未提供的目标类型、CallerSensitive 绑定、错误签名、超过 32 参数等情况均有明确失败边界。

## 已验证范围

- Owner／只读池的 actual 与独立 canonical COFF 一致；272 字节只读池及其 14 个地址重定位另有物理检查。
- 11 组缓存原生测试覆盖四个 OS 线程、16 个竞争 RMN、容量、busy／关闭顺序、真实小堆 OOM、显式静止回收时的单根保活和撤根后回收。owner fixture 中的 handler 是不执行的标记，分派另行验证。
- 17 组解析原生测试覆盖实际观察到的 Static／Special 签名、引用和小整数规范化、相同键复用、鲜分配 VMInfo、Latin1／UTF16 名称、加载器约束、已有 pending、类回调失败和未提供范围。正常对象字段由汇编初始化。
- 类型化分派组件的 13 组、55 次调用验证了原 Java 入口、已有 receiver 的构造器、四线程、真实回调内显式回收、pending 和中途根申请失败后的清理。测试中的类初始化回调不等于整套原版类初始化。

持久测试入口为 [owner native tests](../tests/method_handle_intrinsic_owner_native.py) 与 [resolver native tests](../tests/method_handle_intrinsic_resolve_native.py)。输入 DLL 和忽略的输出目录由命令行显式提供。临时构建、观察脚本、原版输入及生成产物不进入 Git。

## 实际原版运行

`567 image-a` 在原 `560B` 图上替换两个入口／路由对象，新增八个汇编代码或只读数据对象。原 Java 来源 f967、16 段根跨度、普通根 29,319、旧 MHRO 根 8,192、576／48／128 字节报告 ABI 均保留。LINK 成功及组件验证不记作整镜像独立 PE 重链接验收。

无账号的原生服务器 `--help` 启动探针仍退出 70：70 个保护域与 37,856 条绑定全部发布，Gate 进入 Main 前置阶段，但 Main 类初始化和方法体尚未完成。保留的一个监视器使严格清理检查返回 170；没有清空状态或放宽检查。

新的自有子进程硬件观察捕获首次 kind20 为 `MethodHandles.Lookup.resolveOrFail` 的方法 47271／PC44，写点在旧 MHRF field service。原始栈和正常 MemberName 确认此次为 REF5 `BoundMethodHandle.speciesData()`、持有类 ID4865、返回类 ID4869、零参数，尚无 RMN。原声明 UID45349 是包内可见的 abstract 方法，修饰位 0x0400、Code0；它需要普通抽象成员解析及虚分派身份，不能为该声明伪造 Java 方法体。当前字段域明确拒绝普通实例方法解析。

同一时刻，新缓存实际有两个 live 记录：Static `(Object,Object,MemberName)Object` 和 Static `(Object,MemberName)int`。两个正常零字段 RMN、Class4941 和唯一根容器链均已实际读取并检查；该样本没有 Special 记录，不能据此声称其已被原版调用。观察仅更改硬件调试寄存器，没有写入 Guest Context、对象字段或代码。

这份567运行记录没有建立完整 MethodHandle 调用链、Main 帮助输出、客户端窗口或世界启动验收。其后普通 REF5 实例声明解析与 VMInfo 已继续实现，新的实际运行和剩余边界见[普通实例方法解析记录](METHOD_HANDLE_VIRTUAL_RESOLUTION.md)。编译器／LambdaForm 调用接线仍需继续推进。
