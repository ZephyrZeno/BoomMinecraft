# 普通实例方法的 MemberName 解析

下文记录普通类方法的早期实现。后续对公开接口方法的支持和当前启动结果见[接口方法句柄解析与分派](INTERFACE_HANDLE_RESOLUTION.md)。

这一阶段补充普通 REF5 实例方法的符号解析，以及其规范 REF5／REF7 记录和 Java 视图的 VMInfo。游戏侧实现仍全部为汇编。它解析声明身份，不为 abstract／Code0 声明制造 Java 方法体，也不因此声称已实现虚目标执行、完整 MethodHandle 或 Minecraft 启动。

## 固定来源目录

MHVR128/1 绑定现有 MHRM、NMTH144、原 Class／MethodUID 命名空间、canonical epoch 和 BSPC namespace。其 dense UID Row32 包含原 UID、声明类、声明槽、canonical flags、signed index、状态及保留字段。原声明槽保持原义，不替换为虚表索引。

原目录覆盖 530,837 个 UID，当前支持 345,852 个普通类实例声明：222,509 个 virtual、123,343 个 direct。其中包括 6,345 个 abstract 声明和 978 个 native 声明；它们的元数据可解析，执行能力另行判定。接口、静态、初始化方法及未提供的来源域保留明确拒绝边界。返回／参数类型不可用的行不会绕过原查找与类型约束检查。

虚调用使用明确的本 VM **logical selector** 编号，不冒充 HotSpot 的物理 vtable 偏移，也不把 UID 改名作槽号。编号由来源 loader、类名、方法名及 descriptor 的 UTF-8 顺序确定。Selector Row16 可反向验证 UID、声明类／槽和原 NMTH ordinal；后续 receiver selection 仍需与原虚分派表接线。private／final 方法和 final 声明类按来源规范为 REF7，index 为 -2；其余普通虚声明为 REF5，index 非负。

实际 `BoundMethodHandle.speciesData` 是 Class4865、UID45349、声明槽11、修饰位0x0400、Code0，返回 Class4869。它对应 logical selector19461、NMTH ordinal38389。原已存在的 dispatch 表9596及其18行保持原样，并有来源／实际 COFF／PE 地址重定位核验。没有为该抽象声明新增 body。

## 解析及记录发布

[provider](../native/providers/mhn_virtual_resolve.asm.inc)复用原普通成员查找代码。查找本身已支持类自身、父类和抽象声明；新路径保留原访问检查、类型描述符和调用者加载器约束，先完成这些检查，再判断 static 冲突，随后查询 MHVR 得到真正的 canonical flags 和 index。

未解析的 REF5 进入新服务；已有普通 REF5／REF7 记录可进入查询。未解析的 `findSpecial`、接口和数组特例不混作普通 REF5。其余静态、构造器、字段及特殊签名请求仍委托原 handler。

[独立 interner](../native/kernels/mhn_virtual_owner.asm.inc)检查正常 RMN／Class 镜像、原 Row144、UID=ClassMethodRange.first+slot、修饰位、CallerSensitive、epoch、namespace 和 selector 反向身份。它复用原 Record128 和 8,192 个根，不改原 REF6 interner、find、close 或任何 Java 对象布局。强根提交之前不插入 Java 回调。新的 canonical flags 只写 clazz／method／flags，保留原 name／type／resolution。

原 protected 子类／包访问判断保留。实际 receiver 限制由后续原 Java `Lookup.restrictProtectedReceiver` 完成；解析时没有 receiver，不伪造对象来替代该步骤。数组 `Object.clone` 的专门解析规则尚未由这一普通类域覆盖。

## VMInfo 与 Java 视图

VMInfo 继续分配新的 Object[2] 和新的 Long，第二个元素为传入的同一 MemberName；临时根及 owner lease 在失败和 pending 路径也释放。Long 使用来源记录的 index。

`MemberName.asSpecial`／`asNormalOriginal` 只改变 Java view 的 reference-kind bits，不另造底层方法身份。canonical Record.flags 必须与来源目录完整一致；Java view 可在 REF5／REF7 之间变化，其他 bits 必须相同。两种 view 共用 RMN，保留来源 canonical index：virtual 的 REF7 view 仍可返回非负 index，direct 的 REF5 view 仍返回 -2。不能按 view 的 REF7 单独重算 -2。

持久源组合工具为 [resolver renderer](../scripts/method-handle-virtual-resolve-source.py) 和 [owner renderer](../scripts/method-handle-virtual-owner-source.py)。旧 lookup 由 renderer 直接组合，不复制一份逐渐漂移的生产内核。

## 验证及实际运行

独立 owner 的11组原生测试验证了 abstract 元数据、private／final 规范化、CallerSensitive、原 bank 与构造器／静态记录共存、四个 OS 线程、真实容量耗尽、busy close、根保活与撤根回收。复用 lookup 的27个原生用例验证了抽象／继承／覆盖、静态冲突、来源和描述符边界。新完整服务的18组原生用例覆盖正常解析、fresh VMInfo、双向 Java view、共享 RMN、继承身份、访问／加载器错误顺序、回调失败清理和四线程。来源目录另有22个边界测试。测试使用正常 ASM heap／Class／RMN，受控异常类和初始化回调不等于整套原版 Java 执行。

`572 image-a` 已实际链接并运行，原 Java 来源 f967、16段根、原 29,319 个普通根及旧 8,192 个方法句柄根不变。Core directory、owner 与 provider 各有独立 actual／canonical COFF；整个新镜像尚未计作独立完整 PE 重链接验收。

无账号的服务器 `--help` 探针仍退出70。70个保护域、37,856条绑定及 Main 前置 gate 均通过；Main 类初始化和方法体仍未完成。当前保留两个监视器，严格清理返回170；没有清空状态或放宽检查。

新的自有子进程观察中，首次 kind20 已从旧 REF5 拒绝点移到 runtime DLL 的 Unsafe memory `um_unbound`：原 FieldID29199 为 `SimpleMethodHandle.BMH_SPECIES`，Field64 标记 static reference／unbound，address callback 为0。该类及真实静态存储已经被选入；旧 Unsafe memory 合同原本没有提供静态字段域。捕获的 `VerifyAccess.isTypeVisible`／PC30 是保留的 Context 位置，不能把它误判成 `Object.class` 的镜像缺失。

后续[静态 Unsafe 汇编支持](UNSAFE_STATIC_MEMORY.md)已核对真实存储、原注册根、FieldID 和 memory-order 语义，保留原 unbound 标记并使用独立绑定目录。578实际探针已越过上述静态写入，自然退出86，held monitors 为0、严格资源清理通过；当时的停止点是反射构造器的 MethodHandle.invokeExact()Object。后续[实际调用接线](METHOD_HANDLE_INVOCATION.md)已在588镜像中越过该处，新的 native 停止点为 Unsafe.allocateInstance；普通 prepared-LF 入口与特殊签名桥已分别验证。完整 MethodHandle、Main、客户端和世界启动仍待继续验证。
