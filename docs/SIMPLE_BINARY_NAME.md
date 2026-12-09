# Class 简单二进制名原生查询

后续已接入本文末尾的 DOM 方法缺失点，当前入口进展见[原版 DOM 执行闭包](DOM_EXECUTION_CLOSURE.md)。以下保留本阶段的独立实现与验证范围。

## 实现

新增 `Class.getSimpleBinaryName0()Ljava/lang/String;` 的汇编实现。它查询本类原始 `InnerClasses` 项的 `inner_name_index`，不是 Java 层 `getSimpleName` 的二进制名截取逻辑；不加载外部类，也不初始化被查询的类。原生语义依据 [OpenJDK 21 的 JVM 入口](https://github.com/openjdk/jdk21u/blob/master/src/hotspot/share/prims/jvm.cpp)及[本类属性查找](https://github.com/openjdk/jdk21u/blob/master/src/hotspot/share/oops/instanceKlass.cpp)，并以本机锁定 JDK 的受控测试复核。

目录包含 116108 个逻辑身份：59752 份原始／已生成 Classfile 得到逐类来源核对；115966 行有明确结果，其中 22000 行具有原始内部名，93966 行明确返回 NULL。原目录中缺少元数据的 142 个身份保持错误 20，未当作 NULL 成功。匿名类零名称索引、数组和原始类型与“无来源”分开处理。

具名结果通过现有汇编堆创建新的、非 intern 的 String 和 byte[]，支持 compact Latin1 与无损 UTF16。未增加持久 Java 根；沿用当前非移动、显式静止期 GC 边界，不宣称已完成自动 GC 或完整游戏内存优化。

后续身份追加有独立的完整尾段 API，核对旧隐藏／普通／命名类记录不变，保留旧行和 UTF16 区前缀；旧 Classfile 变化要求元数据重建，不把模组变换当作普通追加。目录容量不匹配时停止而非使用过期结果。

## 验证

- 234 项便携测试和 3 项查询 cohort 测试通过；包含 15 项新增原始属性、加载器身份及追加／失效检查。
- 63 项受控汇编测试使用实际汇编堆，覆盖 UTF16、65535 单元边界、错误数据、首次错误、Native Trace 清理及 OOM；8 线程完成 1024 次独立分配。这是服务测试，不是游戏多核性能验收。
- 锁定 JDK 的 28 项开发对照覆盖局部／匿名／隐藏类、同名不同加载器、非 ASCII 名称、fresh String 与两种 compact 设置；JVM 仅用于对照，没有接入游戏运行时。
- 新编译器回执核对 439 份 Rust／汇编输入，原有四个命名代理完整重发射结果一致。666 对象镜像链接成功，2 个变更对象完成完整 COFF／PE 核对及命名重定位闭包；其余 664 个保留。没有按新增函数扩张现有 65518 个 PE 导出。

## 实际原版路径

只读观测确认 UID 41402 的真实汇编调用为代表身份 14608 返回 `JarURLInputStream`，完整 Context 前后相同。保留首次观察器因比较 Latin1 原始字节与 UTF16 单元而失败的回执，修正观察器后独立复跑通过，没有把观察器错误改记为运行时失败或成功。

四个普通代理仍完成定义／初始化，资源清理为 7、native error 为 0。新的外层 Context 是 UID 17744、PC 206；实际诊断 Row48 指向 `com.sun.org.apache.xerces.internal.dom.AttributeMap.setNamedItem(Node)Node`，UID 17246、313 字节 Code，已存在原始汇编缓存但尚未纳入当前执行闭包。下一步接入该方法及完整依赖，不改写外层调用者。

System 仍为 `111`、Main 为 `000`，隔离专用服务器的 `--help` 开发入口尚未完成。完整游戏启动、世界、Vulkan 渲染和游戏内多核／GPU／内存优化仍未完成；时区数据自动准备也仍待补齐。无账号、Computer Use 或 JVM 游戏回退；辅助进程隐藏启动，保留必要来源与回执并清理本轮确认无引用的中间文件。

上阶段见 [Order 注解代理类接入](ORDER_PROXY.md)。本机回执位于忽略目录 `.boom/class-simple-name-v850-a/`。
