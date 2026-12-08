# WatchManager 服务加载 Lambda

2026-12-08，Windows x64，Minecraft Java Edition 1.21.1。

原版 `WatchManager` 生成的捕获类已完成定义、初始化和实例构造，其 `run` 方法也已进入自研后端生成的汇编。启动继续推进到 Log4j 注解读取，当前阻塞是尚未实现的原生 `Class.getRawAnnotations`。**游戏 Main、完整原版启动、世界创建、客户端 Vulkan 和游戏内优化仍未完成。**

## 原版来源与翻译

实际捕获的 `WatchManager$$Lambda` 为 545 字节，SHA-256 为 `23d827feb13fa86cdf216b3365044ba84113e1c6885a4d45be7409c748ece431`。定义请求 flags 为 7、initialize 为 1、ClassData 为空，lookup 属于原版 `WatchManager`，加载器 2、模块 44。

原版 `WatchManager` 没有 `invokedynamic` 常量。其构造器取得 lookup 后传给 `ServiceLoaderUtil.loadServices`；原版 `ServiceLoaderUtil.callServiceLoader`（UID 510938）通过 Java 调用构造 MethodType、查找静态方法并调用 `LambdaMetafactory.metafactory`。来源检查将这一完整参数前缀与实际捕获的 Classfile 对上。

捕获类的两个 final 引用字段保存 `Class` 和 `ClassLoader`。构造器写入字段，`run()Object` 读取它们并调用已有原版 `ServiceLoader.load(Class, ClassLoader)`（UID 66198）。保留该方法的 CallerSensitive 属性，以及新类的独立调用者身份和原版访问域。

自研字节码后端将两个原始方法编译到八组独立身份，共 16 个方法和 16 个实例引用字段。源码、CP、PC、字段布局和引用前缀均保留；未增加类初始化器、静态字段或静态失败根。

## 大回执与字段元数据

新增正式编译工具 [boom-derived-source](../src/bin/boom-derived-source.rs)，复用已有库的流式父回执校验和字节码到汇编后端。旧快照程序在读取较大的父回执时失败；当前构建处理了实际约 78 MB 的父回执，并通过 19 项相关库测试。Classfile 和普通输入的限制保持不变。

完整混合命名空间约 76 MB，字段编译输入仅需新槽。[字段视图投影器](../scripts/derived-instance-field-metadata-source.py) 提取全部新槽的精确副本并保留完整命名空间引用。编译器继续独立核对原始 Classfile、保留身份和每个字段。定义渲染器显式接受已锁定的小视图，并比较其所有新槽、原始 Class 和命名空间身份。

该视图通过 14 项语义拒绝检查；定义支持检查共 52 项，含 8 项实际定义和 44 项拒绝检查。旧全命名空间路径的 45 项检查也通过。当前定义汇编与上一提交的渲染器使用完整输入生成的结果逐字一致。

## 实际运行证据

| 范围 | 结果 |
| --- | --- |
| 自研编译与汇编 | 16 个真实 Java 方法身份；59 组独立汇编目标完整 COFF 一致 |
| 当前图 | 590 个对象、310 个元数据所有者；58 个替换、2 个新增 |
| 链接后核对 | 60 个变化对象及 9 个保留对象；另完整核对实际诊断所有者，共 70 个不同对象 |
| 既存签名 | 412 次 ABI1、1 次 ABI2 汇编规范化调用；293 个完整消费者键 |
| 类型与字段 | 类型 116048、方法 548810、字段 196439、运行时记录 110162 |
| 隐藏类银行 | 42 个模板、336 个槽；先前 3897 个普通生成类保持身份和顺序 |
| GC 根 | 93 个区间；选定区间 83 个、54425 个单元；现有动态计数覆盖新类型 |
| 原版入口 | 自然退出 86，未超时；System 初始化完成，Main 标记 000，stdout 为空 |
| 退出资源 | 清理标志 7、原生错误 0、最终持有监视器 0，目录资源与缓冲区租约已释放 |

硬件断点直接观测到汇编构造器 548794 和 `run` 方法 548795 执行。实例类型为 116040，payload 为 16 字节、引用数为 2；`run` 入口读取到构造器存入的真实服务 Class 和 ClassLoader。定义银行的模板 41、槽 328 处于成功状态 4，ClassData 为空，其余七个新槽尚未使用。

以上证明本次捕获类的实际定义、构造和方法入口执行。未把它扩大为服务枚举全部完成、全部反射行为正确或完整游戏启动成功。

## 下一阻塞

最早的诊断写入位于已核对机器码的 `boom_diagnostic_stop`，对应原版私有原生方法 `Class.getRawAnnotations()byte[]`，UID 41438、诊断行 106782。原生入口观测到的接收者表示 `AbstractStyleNameConverter$Black`，类型 51562；其锁定原版 Classfile 包含 28 字节 `RuntimeVisibleAnnotations`。

最终 Context 为 `PatternParser` 构造器（UID 507705）、PC 117；该 PC 对应最后检查过的 `ConverterKeys` Class 字面量，实际原生接收者通过单独观测确定。后续已实现并实际观测该汇编原生入口返回真实注解字节，见[Class 注解字节读取](CLASS_RAW_ANNOTATIONS.md)，其中记录了新的阻塞。

本地 `.boom/watch-manager-service-loader-v815-a` 保留来源、编译、配对汇编、PE、原版入口及构造器/方法观测回执；关键入口为 `Code-source-handoff.json`、`PE-a/verification.json`、`run-a/strict-reports.json`、`run-defined-state-a/verification.json` 和 `next-original-Source-a.json`。开发命令见[开发文档](DEVELOPMENT.md)。所有辅助进程无窗口运行；本轮没有账号、世界、桌面操作或图形启动测试。
