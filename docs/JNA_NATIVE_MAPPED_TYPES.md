# NativeMapped 接口与类字面量（v1010）

Windows x64 上的 Minecraft Java 版 1.21.1 汇编服务端六次独立运行均越过 `IntegerType.nativeType()`，在定义 JNA 注解代理时停止。启动参数为 `nogui`，没有使用账号或 JVM 回退。服务端尚未就绪，未创建世界。

## 从一个诊断找到三个方法体

[上版](JNA_INTEGER_VALUES.md)运行结束时，异常已经传播到外层调用方。保留下来的诊断指向 `IntegerType.nativeType()`。[接口扫描器](../scripts/original-entry-interface-batch.py)把这条诊断与单独验证过的接口调用点关联起来，保留进程实际报告的上下文。它回读 `NativeMappedConverter` 构造函数在字节码偏移 59 处的 `invokeinterface`，核对调用方、常量池、接口声明和接收者表，对共用同一实现的接收者只发出一次编译请求。

| 原版实现 | 接收者记录 | 方法体长度 |
| --- | ---: | ---: |
| `IntegerType.nativeType()` | 56 | 8 字节 |
| `PointerType.nativeType()` | 150 | 3 字节 |
| `WinCrypt.CertStoreProviderName.nativeType()` | 1 | 3 字节 |

三个方法合计 8 条字节码指令，自研后端生成 6 个汇编过程。独立汇编的三对目标文件均一致，11 个导入都有实际实现。接收者数量只描述表中覆盖范围，不能据此推断三个方法都已执行。

## 复用 Pointer.class

`IntegerType` 通过 `Object.getClass()` 取得实际类型，另外两个实现直接读取 `Pointer.class`。[批量编译检查](../scripts/original-ready-batch.py)把[原始类字面量证明](../scripts/original-class-literal-admission-source.py)与各自的字节码、类文件摘要和 COFF 导入逐一匹配。两个不同的调用点指向同一种类型，使用现有的类池和加载过程，未增加类记录、静态根或编译器编号。

## 验证范围

[链接检查器](../scripts/original-ready-dispatch-linked.py)验证了接口表的全部 207 条记录以及三个方法的实际入口。最终 EXE 中还核对了两处类字面量使用的类池地址、类型编号和加载入口，并复查了 40 张虚调用表及 52 个反射构造入口。

接口分派表的 3,368 次逐字节模拟损坏检查包含在 119,170 次只读校验中。[类字面量检查器](../scripts/original-class-literal-linked.py)另行验证了两处加载过程的 36 个字节，逐个改动均被拒绝。113 组离线测试共 1,017 项通过，含[调用来源](../tests/original_entry_interface_batch.py)、[接口表](../tests/original_ready_dispatch_linked.py)、[类字面量导入](../tests/original_ready_batch.py)和[参数寄存器](../tests/original_class_literal_linked.py)检查。

## 当前停点

六次普通运行都进入原版主方法，阶段为 `[1,1,0]`，退出码 70。没有出现新的方法诊断编号。最终错误上下文停在 `WindowsHardwareAbstractionLayer.createProcessor()`。两个独立诊断进程都记录到更早的错误，在 `Proxy$ProxyBuilder.defineProxyClass` 偏移 122 处，汇编类字节匹配过程返回了错误 20。

旧观测工具未显式设置每次启动的临时目录，最初没有捕获新代理。将临时目录统一设在各自的测试目录后，另外两个独立进程都请求定义 `jdk.proxy2.$Proxy17`，两份 2,811 字节的类文件完全一致。该代理实现 `com.sun.jna.Structure.FieldOrder`，使用应用类加载器和动态模块 `jdk.proxy2`。

自研编译器已独立翻译代理的 8 个方法，共 334 字节原始方法体。两次独立汇编结果一致，17 条异常处理记录均保留。代理涉及的 48 个待补方法与原有清单相同。下一步要接入代理的类定义、5 个静态字段、调用表和一个新增字符串所需的两个根，再重跑原版入口。本轮普通运行的 EXE 尚未包含这个代理。
