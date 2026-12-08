# Sealed 类型的原生候选列表

本轮为 `Class.getPermittedSubclasses0()Class[]`（UID 41503）实现汇编服务。它读取来源已锁定的 `PermittedSubclasses` 属性和常量池身份，返回已解析的普通类或接口；属性不存在时返回 NULL。完整原版游戏、世界、客户端和 Vulkan 整体验证仍未完成。

## 原生入口与 Java 层边界

OpenJDK 的[原生入口](https://github.com/openjdk/jdk21u/blob/master/src/hotspot/share/prims/jvm.cpp)取得候选 Class 列表；[Class 的 Java 实现](https://github.com/openjdk/jdk21u/blob/master/src/java.base/share/classes/java/lang/Class.java)继续筛选直接子类型并执行权限检查。本项目保留这一边界，避免在原生服务中提前删掉本应由原版 Java 处理的候选。

锁定原版 Classfile 中的 `getPermittedSubclasses`、`isDirectSubType` 和 `isSealed` 三个方法已经位于既有字节码到汇编结果中。本轮保留它们的原始 Code、调用关系和权限逻辑，补齐缺失的原生入口；没有用宿主 Java 执行这些方法。

[来源生成器](../scripts/class-permitted-subclasses-source.py)区分属性缺失、属性存在但为空，以及当前运行时不支持的类型。它保留每个候选的原始 CP 索引、名称、定义加载器解析和类型身份，排除数组候选及在锁定输入中找不到的名称。已知存在却尚无准入 TYPE 的候选不能伪装成缺失项。

当前目录覆盖 116048 个类型身份，其中 449 个类型有 sealed 属性，共 1281 个已解析候选。已有 JCLS 层次省略的 142 个类型保持明确不可用状态。本轮没有扩大这些类型的运行时准入。

## 汇编执行与验证范围

[汇编服务](../native/providers/class_permitted_subclasses.asm.inc)核对规范 Class 接收者、JCLS/堆身份及规范 `Class[]` 类型。存在属性时，每次分配独立的托管 `Class[]`，包括零候选的情况；元素使用现有汇编 Class 镜像服务。返回数组的修改不会改变目录；本操作不执行被查询类型的初始化，不使用宿主回调或永久缓存。

既有 Context 错误和偏移 16 的 pending Throwable 保持原有协议；分配失败向上传播。当前固定映像中的名称解析在来源阶段完成，Class 镜像分配由汇编执行。动态类路径、运行时解析回调、类卸载、自动 GC 或任意新加载器异常的完整处理不在本次验证范围。

- [来源测试](../tests/class_permitted_subclasses_source.py)：18 项，覆盖属性存在性、零候选、CP 索引、候选解析与加载器身份，以及损坏属性、未准入类型和不完整目录的拒绝行为。
- [汇编运行时测试](../tests/class_permitted_subclasses_native.py)：21 项，使用真实汇编堆、Class 镜像和类型化数组，覆盖 NULL 与空数组、候选顺序、普通类及接口、独立返回数组、错误和 pending Throwable、损坏元数据、内存不足与并发分配。

这些受控测试不作为 Minecraft 完整启动或游戏内多核优化完成的证明。类变换、加载器解析结果或命名空间改变时，启动编译流程必须重新生成本目录，并同步更新现有接口、注解与常量池来源。

## 原版入口验证与下一阻塞

当前实际图为 596 个对象、316 个元数据所有者。本轮新增两个服务对象，并从原诊断对象中仅移除已实现的 `boom_m41503`；其余诊断内容通过完整来源逆变换核对。三个变化对象各自完成独立配对汇编及完整 COFF 比较。

新映像进一步核对三个变化对象、保留的启动入口和四个注解/接口服务对象，共八个完整对象及被引用的命名重定位闭包。随后对实际写入错误的既有模块服务再做完整 COFF 到 PE 核对，共九个不同对象。这不代表所有 596 个对象重新通过了来源及 COFF 审计。

原版执行路径中，规范 `Retention` Class 对象进入新汇编服务，并在属性缺失时返回 NULL；Context 错误和 pending Throwable 均为空。该实际观测覆盖缺失属性分支；存在属性、候选数组及空候选等分支由上述受控测试验证，没有宣称实际逐一查询了全部 449 个 sealed 类型。

原版入口自然退出 70，未超时；System 初始化完成，Main 标记仍为 000。新的 Context 20 首次写入来自模块定义服务。错误退出前持有两个监视器，既有错误中止流程释放了两个，最终为零；清理标志为 7、原生错误为 0，目录句柄和缓冲区租约已释放。

新的边界是原版 `Module.defineModule0`（UID 42293）：代理类流程请求定义 `jdk.proxy1`，包含 `com.sun.proxy.jdk.proxy1`、`jdk.proxy1` 两个包。独立的写入前观测确认，该名称不在现有 65 项封闭模块目录中，现有汇编服务明确拒绝继续。本轮没有忽略该调用或伪造模块发布成功；后续需要扩展动态模块的身份、根生命周期、包登记、读/导出图及类定义归属。

最终 Context 的 `Module.<init>`（UID 42233、PC 81）对应最后检查过的 `Set.toArray` 调用。实际错误写入点是模块服务内偏移 2827，两者分开保存。所有调试观测只改调试寄存器，没有修改 Context、Java 数据或游戏代码。

本地 `.boom/permitted-subclasses-v818-a` 的主要回执为 `source-a/verification.json`、`machine-a/verification.json`、`PE-a/verification.json`、`return-observation-a/verification.json`、`run-a/strict-reports.json`、`module-writer-PE-a.json`、`module-request-c/verification.json` 和 `next-original-Source-a.json`。
