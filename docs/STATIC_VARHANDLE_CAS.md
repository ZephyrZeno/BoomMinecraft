# 静态引用原子更新与服务端启动堆（v974）

Windows x64 上的 Minecraft Java 版 1.21.1 服务端汇编入口已越过
`EventHelper.isLoggingSecurity` 中的 `VarHandle.compareAndSet`。新的两个停点分别是
进入主方法之前的动态类定义，以及进入主方法之后的 SHA-384 类初始化。
本轮没有进入世界、验证玩家启动器闭环或运行客户端。

## 实际启动结果

每次都从独立进程和新目录启动，启动流程在创建进程前准备 JDK 资源。进程使用同一套原版输入，
不读取账号文件，也没有 JVM 或 GraalVM 回退。下表中的次数只描述本次观察。

| 开发入口 | 次数 | 观察结果 |
| --- | ---: | --- |
| 128 MiB 堆 | 5 | `Lookup$ClassDefiner.defineClass`，UID 47313、PC 57，退出码 70 |
| 128 MiB 堆 | 2 | 在 `Arrays.copyOfRange` 的字节数组克隆或 `Arrays.copyOf` 的分配处出现 Context 3，报告阶段退出码 74 |
| 512 MiB 堆 | 4 | 同一动态类定义停点，尚未进入主方法，退出码 70 |
| 512 MiB 堆 | 2 | 已进入原版服务端 `main(String[])`，首次诊断为 10310，退出码 86 |

旧堆的两次分配失败均保留了 18 份观察报告，但缺少最终 VM 报告，无法据此确认清理结果。
退出码 74 对应报告阶段，具体失败步骤仍待确认。新增的[开发入口堆设置与记录](../scripts/entry-heap-budget-source.py)
在释放堆之前读取计数器，独立记录目录报告结果，保持原错误返回值。它只在构建开发入口时应用。

512 MiB 版本的六次执行均自然结束，三段 System 初始化均通过，清理标志为 7，
原生错误为 0。两次进入主方法的对象分配峰值为 109,959,216 和 109,934,464 字节，
均高于旧堆扣除管理空间后的 107,374,080 字节容量。两次记录的回收次数均为 0。
扩大堆用于定位后续停点，仍需验证自动回收、内存占用及长时间运行表现。

## 调用适配与并发验证

[来源检查](../scripts/varhandle-static-reference-cas-source.py)将诊断 348 对应到
`EventHelper` 的常量池项 183。这个调用以字面量 `null` 为旧值，
尝试向静态字段 `securityLogger` 写入 `System.Logger` 引用。
[调用生成器](../scripts/varhandle-static-reference-cas-assembly.py)按原始字段表定位
`exact` 和 `fieldType`，并核对两个 `Class.cast` 和 `Unsafe.compareAndSetReference` 的已有绑定。

[汇编适配器](../native/providers/varhandle_static_reference_cas.asm.inc)验证句柄、布局、
参数和调用模式后，保留原始参数并进入已选的 `FieldStaticReadWrite.compareAndSet`（UID 49147）。
精确模式下类型不匹配会构造 `WrongMethodTypeException`，尚未复现 JDK 的详细异常消息。
暂未覆盖任意参数类型转换或其他 VarHandle 访问模式。

- [原生测试](../tests/varhandle_static_reference_cas_native.py)共 44 个案例。8 个线程向同一位置提交不同引用，
  80 轮共 640 次调用。每轮恰好一个线程成功，最终引用与获胜者一致。原子回调和异常构造器由受控汇编测试程序提供。
- 最终开发映像包含 1,033 个对象，其中 4 个为本次新增或替换。核验了调用记录、跳转和原始目标，
  逐字节更改记录及入口的 172 个测试均被拒绝。保留的调用签名与分派表另有 4,248 个反例通过。
- 521 项 Python 回归测试、120 项 Rust 编译器测试通过。上述并发验证未测量游戏帧率或多核加速比。

## 下一批原始方法

两次报告的最后 Java 调用位置均为 `ConcurrentHashMap.get` 的 PC 149。
[初始化请求解析器](../scripts/original-initializer-stop-source.py)复核物理诊断行、所属对象与原始类文件，
将诊断 10310 绑定到 `boom_batch_initialize_15522`，避免把调用方误判为缺失方法。

| 顺序 | 类 | 本轮状态 |
| --- | --- | --- |
| 1 | `DigestBase` | 沿用既有类状态 |
| 2 | `SHA5` | 已准备初始化方法 UID 142033 和静态字段 |
| 3 | `SHA5$SHA384` | 已准备初始化方法 UID 142036 和静态字段 |

自研后端以 4 个工作线程重新翻译了后两个类的 20 个方法，共 1,376 字节原始 Code、811 个字节码位置。
40 个方法入口和方法体与原有编译结果逐一一致。加入两个初始化过程和一个 `long[]` 克隆入口后，
43 个过程通过独立双份汇编。候选类状态可按反向修改完整恢复，预计普通静态根从 73,183 增至 73,187。

**这批方法尚未链接进上述启动映像。** 后续需接入类状态、更新运行时元数据、核对并替换 7 个诊断入口，
重新链接并执行原版启动。动态类定义的分支也仍需单独处理。

[上一阶段](INT_CAPTURE_PREDICATE.md) · [实现记录](IMPLEMENTATION.md) · [项目首页](../README.md)
