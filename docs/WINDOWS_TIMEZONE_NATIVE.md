# Windows 时区原生桥接

## 真实停点的修正

上一阶段报告的最终 Context 为 `ConcurrentHashMap.get` UID 67878、PC 1，但它不是缺失实现的身份。只读执行断点在诊断发布前读到实际 Row48：类别 2、ClassID 6670、UID 66727、符号 `boom_m66727`。

锁定原始 Class 表明，缺失的是 `java.util.TimeZone.getSystemTimeZoneID(String)String`：private static native、access `0x10a`、没有 Java Code。原始参数确实是项目虚拟 `java.home`。因此本轮补原生时区实现，不修改或替换 `ConcurrentHashMap.get`／`Object.hashCode`，也不把调用者坐标冒充原生目标。

## 实现

新增 `native/providers/windows_timezone.asm.inc`，以汇编实现两个原始 native：

- `getSystemTimeZoneID`：查询动态时区及地区，读取**实参指定的** `java.home/lib/tzmappings`，按文件顺序匹配国家或 `001`。处理禁用动态夏令时、注册表键名及旧 StandardName／TZI 匹配路径。
- `getSystemGMTOffsetID`：读取 `ActiveTimeBias`；不可用时使用 TZI 的基础 Bias，生成有符号 GMT 标识，包括零及有符号整数边界。

平台语义参考 [OpenJDK Windows TimeZone](https://github.com/openjdk/jdk21u/blob/master/src/java.base/windows/native/libjava/TimeZone_md.c) 与 [JNI 入口](https://github.com/openjdk/jdk21u/blob/master/src/java.base/share/native/libjava/TimeZone.c)。系统读取使用 Win32 API，未更改系统时区。ABI 取自 [Microsoft 结构定义](https://learn.microsoft.com/en-us/windows/win32/api/timezoneapi/ns-timezoneapi-dynamic_time_zone_information)，另以本机 SDK 编译期断言核对。

路径支持原始 String 的 Latin1／UTF16 表示；映射文件流式读取，单行存储有界，支持三字段及旧四字段记录。映射缺失采用原始 GMT 偏移降级，动态时区查询失败返回 NULL；这些是原生方法的返回语义，不是 JVM 回退。非标准映射文件及所有 OOM 细节的逐项等价性尚未证明。

结果通过既有汇编 String 工厂创建。每次调用的临时缓冲与句柄独立拥有、及时释放；错误与 pending 不会被 trace 清理覆盖。当前堆仍采用既有非移动／静止点收集约束，不宣称支持并发移动 GC。

## 验证范围

- 从原始 Class、布局、Trace 行和实际诊断核对两个声明，13 项 Source 拒绝检查通过。
- 56 个汇编执行场景，加 64 次并发调用：覆盖真实映射文件 IO、真实只读系统时区、UTF16 路径、地区与全球项、旧格式、跨块及坏行、偏移边界、旧注册表路径、资源释放与首错保护。
- 测试的 Java 堆成员检查、String 工厂和 Trace 对等体为受控汇编；不据此宣称真实 Java 时区规则、GC 或完整游戏已通过。
- 13 项 SDK 编译期断言通过；C 文件仅作头文件 ABI 检查，没有链接或运行在游戏中。
- 22 项字节码 Source 与 61 项 emitter 测试重新通过。新编译器回执覆盖新增汇编文件，工具机器字节与上一版本相同，原有生成 Code 不重写为旧版本。

## 实际镜像

本轮已链接并执行 642 对象镜像，替换诊断对象、增加时区汇编对象。两个变更对象完成 COFF／PE 及命名重定位闭包核对；另外重新物化保留的入口对象以核对根表，未把全部 642 个对象记作本轮新物化。97 个根区间及此前隐藏类、普通代理、查询表与生成 Code 保持有效，没有分配新 Java 身份、伪造 Java Code 或增加持久 Java 根。

只读执行观测确认：原版入口实际进入 UID 66727 的完整 traced 汇编入口，按真实 `java.home` 查找映射后返回真实 Java String `GMT+08:00`。该虚拟目录没有映射文件，因此本次实际走 GMT 偏移路径；结果不是硬编码的时区。调用前后完整 Context 相等，返回时临时缓冲及句柄拥有计数均为零。UID 66728 尚未在实际原版路径观测到调用，其执行覆盖仍限于受控汇编测试。

原版入口复跑后，三个普通代理仍完成定义及类初始化，资源清理检查通过，实际 Main 阶段仍为 `000`。新停点的诊断 Row48 指向 ClassID 6836、CP 90、opcode 182，即 `ConcurrentLinkedQueue` 对 `VarHandle.weakCompareAndSet(ConcurrentLinkedQueue, Node, Node)boolean` 的签名多态调用；实际调用者是 `offer` UID 68282、PC 57。同一调用点也用于 `addAll`，诊断行中的代表 UID 68290 不是被调方法身份。下一步按该原始调用的原子性、内存顺序、字段来源与错误契约实现，不以调用者坐标猜测目标。

完整原版启动、世界、Vulkan 游戏渲染及游戏侧多核／GPU／内存优化仍未完成。

后续已完成该队列 weak-CAS 调用的接线和真实返回观测，见[引用字段 CAS 与原版队列](REFERENCE_WEAK_CAS.md)；时区规则数据的自动打包仍待补齐。

本机回执在忽略目录 `.boom/hashcode-dispatch-v842-a/`；名称沿用最初调用者调查，实际目标以诊断 Row48 和原始 native 声明为准。长期代码与测试分别为 `scripts/windows-timezone-source.py`、`tests/windows_timezone_source.py`、`tests/windows_timezone_native.py` 及其汇编测试对等体。所有辅助进程隐藏启动；未读取账号，也未接触现有世界。
