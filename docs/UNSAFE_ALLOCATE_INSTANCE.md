# Unsafe.allocateInstance 汇编接入

原 `jdk/internal/misc/Unsafe.allocateInstance(Class)Object`（UID113266）的正常对象分配接口已用汇编实现，并通过独立正常堆与原 native ABI 验证。它先核对规范 Class 与可实例性，执行原类初始化，再使用既有布局分配零值对象；目标构造器不会被调用。

实际593镜像已链接并运行，但 Main 类初始化仍失败。本次首个 kind20 已通过自有子进程只读捕获绑定到原 Java `Invokers.invokeBasicMethod` 抛出的 InternalError，而非分配服务直接写出的 unsupported。该结果不能证明原版分配已经返回，也不计作 Minecraft 启动完成。

## 分配路径

只读 UAIP192/1 绑定原 heap cell、RTYP2、JCLS144、Class flags、InitMap、Unsafe 布局及旧 MHRO owner。服务验证 heap／epoch／JCLS／RTYP 身份后，才取得临时 Scratch 根。规范 Class 来自现有 JCLS 反向身份表，不能用普通对象冒充。

[来源工具](UNSAFE_ALLOCATION_SOURCE.md)生成的 TypeID 索引只指向真实旧 Row40，不复制布局或伪造初始化状态。当前111,815个槽有49,724个正常绑定，其中包含1,870个既有生成类；62,091个非对象或无布局槽为零。原57个缺少 normal 布局的具体类未被提升为可分配。894,712字节目录为只读数据，不新增 LOUT、Class、UID、方法体或持久根。

服务核对 Row40 指针范围／步长、TypeID、kind、TypeDesc、payload、引用前缀与原 LOUT，再经原 ClassDescriptor／真实 pending callback 初始化。随后调用原 `boom_object_new`，不要求默认构造器，也不根据构造器可见性限制分配。

异常路径使用原 InstantiationException／IllegalAccessException 声明、原 Class.getName 与原 String 构造器入口，并以原 exception_set32 发布真实异常。独立夹具中的初始化、名称和异常构造回调是受控 ASM，不能据此声称原 Java 构造链与消息文本已经完整验收。null-Class 的防御拒绝和数组消息边界见[运行时说明](UNSAFE_ALLOCATE_INSTANCE_RUNTIME.md)。

分配策略保留锁定来源中的 RegisterFinalizersAtInit=true：此接口没有目标构造器步骤，也不在分配阶段插入构造器时的 finalizer 登记。

## 原 native 与元数据

原 native113266 是 Class12149 的声明槽85，access0x101，有 IntrinsicCandidate 注解且没有 Java Code。新 façade 复用原 Frame32：method113266、native flag32、declaring Class12149。没有给 Code0 声明制造 Java 方法体，也没有新增 TraceRow 或改变反射可用标记。

剩余诊断对象只删除原 `boom_m113266` 的19字节叶函数及两条真实 COFF 重定位。Row50687 数据和全部其他行、字符串、符号含义、展开信息及代码均保留；同 section 的局部跳转按新地址核对。被 MASM 省略的是已无引用的私有 row-label，数据行本身没有删除。

新 native capability 单独记录113266，保留此前56254、两个特殊签名 CP 的历史 effect 和 WMT 后端的实际 runtime overlay。原 Java 来源 f967、16段根区、29,319个普通根及8,192个方法句柄根不变。

## 验证及实际停止点

29组、98次独立原生请求覆盖两次 fresh 分配、引用和 J/I 字段零值、初始化先于分配且只执行一次、目标构造器零次调用、五类异常、回调中真实 GC、pending Context、跨 owner 元数据、Row40 物理负例、缺布局、真实 OOM 和四个 OS 线程。所有临时根、lease 及 heap 关闭检查通过；安装后的[长期测试](../tests/unsafe_allocate_instance_native.py)也已复跑通过。

组件的 actual／canonical COFF、夹具小 DLL 的完整 PE 和全部49,741条目录地址重定位已核对。本次新整镜像没有计作独立 PE 重链接验收。

303对象的593镜像实际运行后自然退出70，无超时，held monitors=1、cleanup error=170，严格资源检查失败。原失败状态完整保留。70个保护域、37,856条绑定及 Main 前置 gate phase5 仍通过；Main 类初始化和方法体均未完成。

只读观察绑定了 DLL 的 class-initialization exception-unbound 路径，以及原 `Invokers.invokeBasicMethod`（UID46258）PC59 的 ATHROW。真实异常链为：

- InternalError：`JVM cannot find invoker for ()Object`
- NoSuchMethodException：`no such method: java.lang.invoke.MethodHandle.invokeBasic()Object/invokeVirtual`
- NoSuchMethodError：`method resolution failed`

读取覆盖三个正常 Throwable 和有界字符串，没有改写 guest、Context 或代码。当前需继续补 `invokeBasic` 的特殊签名成员解析与 VMInfo，不能用普通 erased native UID 充作可执行方法，也不能清除异常状态来跳过初始化失败。客户端窗口和世界尚未启动。
