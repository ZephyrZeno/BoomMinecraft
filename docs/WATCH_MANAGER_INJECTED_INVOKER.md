# WatchManager 调用类与下一启动阻塞

2026-12-08，Windows x64，Minecraft Java Edition 1.21.1。

原版日志初始化已越过 `WatchManager$$InjectedInvoker` 定义失败的位置。实际运行中的新 Class 完成定义和初始化，但原版 Main、服务器帮助输出、客户端、世界创建和游戏内优化仍未完成。

## 此次接入

使用前一次实际运行捕获的 504 字节 `InjectedInvoker` Classfile，SHA-256 为 `38c9b92c1b4eb97cf073fe244972c7c700043db0ef4413e25c95e39c4746958b`。定义域由原版 Log4j 2.22.1 `WatchManager` Classfile、实际 lookup、请求名称和加载器共同约束，未把非空 ProtectionDomain 当作域一致的证据；运行时仍执行实际域身份检查。

两个原始 Java 方法 `invoke_V` 和 `reflect_invoke_V` 通过现有自研字节码后端生成汇编。为独立定义预留八组身份，共 16 个方法；没有构造字段、类初始化器或额外静态根。调用参数保留已有 `Object[]` 类型，未擦除为 `Object`。

当前类型、方法、字段和运行时记录容量分别为 116040、548794、196423、110154。隐藏类银行现有 41 个模板、328 个槽；已有 3897 个普通生成类记录保持原有身份和顺序。旧 RAF、Perf、Inflater 的 Context 修复保留在当前实际对象中。

同时更新反射、调用目录、签名、常量池、StackWalker、类名目录等消费者。签名中的既存完整 BSGN 键重新通过汇编规范化器处理；新方法携带的是 16 个原始 MHSI64 请求，不应作为新增完整 BSGN 消费者统计。

## 实际验证范围

| 检查 | 结果 |
| --- | --- |
| 两轮独立汇编 | 59 组目标文件完整 COFF 一致 |
| 当前链接图 | 588 个对象、308 个元数据所有者；替换 58 个对象，新增 2 个对象 |
| 链接后机器码核对 | 全部 60 个变化对象及 9 个保留对象完成完整 COFF 到 PE 核对，并解析所需保留命名目标 |
| 既存签名规范化 | 412 次 ABI1、1 次 ABI2 汇编调用；293 个完整消费者键核对通过 |
| 语义拒绝检查 | 命名空间 18 项、GET/SET 命名空间 14 项、新原始签名请求 16 项 |
| 既存 SAM 表 | 113 个声明重新检查 6095 个候选；4325 行及整个汇编保持一致 |
| GC 根目录 | 共 93 个区间；其中选定区间 83 个、54425 个单元，Access 根由动态计数覆盖扩展后的类型 |
| 原版入口实际运行 | 自然退出 70，未超时；System 初始化完成，Main 标记仍为 000 |
| 资源退出检查 | 清理标志 7、原生错误 0、最终持有监视器 0；目录句柄及缓冲区租约已释放 |

实际内存观测确认新 Class 为类型 116032、模板 40、槽 320。定义记录状态为 4；自研汇编定义内核只在初始化检查成功后写入该状态。其加载器为 2、模块为 44，ClassData 等于原版 `WatchManager` lookup Class，其余七个新槽尚未使用。

**这些证据证明类定义与初始化，不证明两个翻译方法已经在此启动路径执行。** 针对 `invoke_V` 方法体入口的一次硬件断点观测未命中；未将该次未命中算作成功。调试观测只更改调试寄存器，不写游戏代码、Java 对象或 Context。

## 下一阻塞

首个错误仍由隐藏类定义内核写入，但实际失败请求已变为 `org/apache/logging/log4j/core/util/WatchManager$$Lambda`：545 字节，SHA-256 为 `23d827feb13fa86cdf216b3365044ba84113e1c6885a4d45be7409c748ece431`。请求 flags 为 7，ClassData 为空；lookup 仍是原版 `WatchManager`。

捕获的类有两个 final 引用字段 `arg$1: Class` 和 `arg$2: ClassLoader`，构造器保存两个捕获值。其 `run()Object` 调用原版 `ServiceLoader.load(Class, ClassLoader)`。下一步将这份实际捕获绑定到原版 invokedynamic 来源，再接入已有捕获 Lambda 翻译流程；尚未为它授予命名空间或机器码执行资格。

后续来源核对确认：该类来自 `ServiceLoaderUtil.callServiceLoader` 对 metafactory 的普通 Java 调用，lookup 由 `WatchManager` 转交。后续定义和执行结果见[服务加载 Lambda 记录](WATCH_MANAGER_SERVICE_LOADER.md)。

最终 Context 的 `ClassLoaderContextSelector.createContext` 并不是最早的错误来源，不能仅凭最终 UID 推断阻塞。实际写入观测和失败请求捕获共同确定上述位置。

## 正式工具与本地回执

新增 [原始签名请求检查器](../scripts/derived-injected-signature-sites-source.py) 直接读取真实 Classfile 的 Code、调用描述符和 PC，检查编译器载体与实际 MHSI64 汇编记录。它拒绝数组擦除、invokeBasic 模式、错误调用者、参数/返回类型、PC、Code SHA、重复身份和遗漏调用等情况；[测试入口](../tests/derived_injected_signature_sites_source.py) 使用实际编译结果并验证 16 项语义破坏。

本地忽略目录 `.boom/watch-manager-invoker-v814-a` 保留以下回执，原版输入和存档不改动：

- `namespace-source-a/verification.json`、`Code-source-handoff.json`、`runtime-source-a/verification.json`：来源、编译与元数据投影。
- `runtime-machine-a/verification.json`、`consumers-machine-a/verification.json`、`code-machine-a/verification.json`、`definition-machine-a/verification.json`：独立汇编比对。
- `image-a/verification.json`、`PE-a/verification.json`：实际链接图与完整目标文件核对。
- `run-a/strict-reports.json`、`defined-state-a/verification.json`：原版入口和新 Class 的实际状态。
- `hidden-request-a/verification.json`、`next-captured-Class-a.json`：下一失败请求及 Classfile 内容。

没有使用 JVM/GraalVM 回退，没有账号测试、桌面自动操作或图形启动。当前候选图仍是原版专用服务器入口的开发验证，不能作为完整原版启动、Vulkan 渲染或游戏性能优化完成的证据。
