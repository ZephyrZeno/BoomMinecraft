# 原版 Class 直接接口反射

本轮为 `Class.getInterfaces0()Class[]`（UID 41376）实现汇编运行时支持。返回值使用现有运行时的规范 `Class[]` 类型，每个元素由原有 Class 镜像服务取得；没有借用 JVM 执行该操作。完整原版游戏、世界创建、客户端及 Vulkan 整体验证仍未完成。

## 来源与语义

[来源生成器](../scripts/class-interfaces-source.py)核对原始 bootstrap `java/lang/Class` 的字节哈希及私有实例原生声明。对普通类和接口，从锁定 Classfile 的 `interfaces` 表提取直接接口，按照已有的定义加载器及系统包解析规则确定类型身份，保持声明顺序。继承或传递接口集合不能代替这张表。

数组按照顺序返回 `java/lang/Cloneable`、`java/io/Serializable`；基本类型和 `void` 返回空数组。所有成功调用都分配独立的托管 `Class[]`，包括没有接口的情况；修改一次调用的数组不会影响下一次调用。被查询类型及返回的接口均不因本操作执行类初始化。

固定映像目录覆盖 116048 个类型身份，保存 146966 个有序接口条目。原有 JCLS 元数据省略的 142 个类型（71 个原始类型及 71 个相关数组）保持明确的不可用状态，运行时拒绝将其当作成功的空结果；这些类型的完整运行时准入没有在本轮实现。其余 115906 个身份有已解析目录。

[汇编服务](../native/providers/class_interfaces.asm.inc)验证规范 Class 接收者、JCLS/堆身份、规范 `Class[]` 描述符及其 Class 组件、接口行范围和每个元素的接口类型。分配和元素填充采用现有汇编堆、类型化数组及 Class 镜像服务。Context 错误、偏移 16 的 pending Throwable 和分配错误按原有协议传播；偏移 24 的不透明执行元数据不是异常标志。

当前堆不在这些调用中自动收集或移动对象。服务不调用可触发 GC 的回调，不发布永久缓存或新增持久根区间；自动 GC、类卸载及动态变换仍需要各自的完整生命周期设计。

## 独立检查

- [来源测试](../tests/class_interfaces_source.py)：16 项，覆盖直接接口与传递集合的区别、顺序、加载器身份，以及缺失、重复、非接口、越界和不完整来源的拒绝行为。
- [汇编运行时测试](../tests/class_interfaces_native.py)：21 项，使用真实汇编堆、Class 镜像和类型化数组分配，覆盖元素身份与顺序、独立数组、基本类型、数组标记接口、错误和 pending Throwable、损坏元数据、内存不足及 4 个线程的 64 次独立调用。

这些测试使用明确声明的受控类型元数据，不作为 Minecraft 完整启动或游戏内多核优化完成的证明。

## 原版入口与下一阻塞

当前实际链接图为 594 个对象、314 个元数据所有者。本轮新增两个接口服务对象，仅从原诊断对象移除已实现的 `boom_m41376` 入口，其余内容通过完整来源逆变换核对。三个变化对象均完成独立配对汇编和完整 COFF 比较。

链接后核对了全部三个变化对象、保留的启动入口、两个保留的注解服务对象及被引用的命名重定位闭包。此范围共六个完整对象，不代表所有 594 个对象重新进行来源和 COFF 审计。类型身份、Class/常量池、Trace、GC 根区间及汇编运行时 DLL 均保持不变。

原版执行路径中的硬件断点直接观测到：查询 `Retention`（类型 4770）时，返回真正的 `Class[]`（数组类型 58158），其中唯一元素为规范的 `Annotation` Class 对象，与原始 Classfile 的直接接口一致，Context 错误和 pending Throwable 均为空。观测只更改调试寄存器，没有修改游戏数据、Context 或代码。

无调试器的原版入口自然退出 86，未超时；System 初始化完成，Main 标记仍为 000。清理标志为 7、原生错误为 0、最终持有监视器为 0，目录句柄和缓冲区租约已释放。完整帮助输出、世界创建、客户端启动仍未完成。

本次验证的下一阻塞是 `Class.getPermittedSubclasses0()Class[]`（UID 41503），诊断行 107003。原生入口单独观测到的接收者仍为 `Retention`；其锁定 Classfile 没有 `PermittedSubclasses` 属性。最终 Context 的 `Proxy$ProxyBuilder.validateProxyInterfaces`（UID 50657、PC 34）与导致诊断的原生方法分开记录。后续已实现通用来源目录和汇编服务，见[sealed 类型原生查询](PERMITTED_SUBCLASSES.md)。

本地 `.boom/class-interfaces-v817-a` 保留回执，主要入口为 `source-a/verification.json`、`machine-a/verification.json`、`PE-a/verification.json`、`return-observation-a/verification.json`、`run-a/strict-reports.json` 和 `next-original-with-receiver-a.json`。

## 目录失效边界

新增普通类、隐藏类模板、类变换或加载器解析结果改变时，启动编译流程必须同步重新生成这张目录、Class/常量池元数据及既有注解目录。未准备的类型不能默认写成空接口列表。目录记录原始 Classfile 和命名空间来源，以便在后续模组阶段检查优化失效边界。
