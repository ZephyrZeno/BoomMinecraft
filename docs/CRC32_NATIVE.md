# 原版 CRC32 字节数组 native 的汇编实现

本文记录 CRC32 接入时的验证范围；后续实际停点已前进到 CLDR 构造器的 Lambda 工厂，当前进展见[原版 CLDR 执行闭包](CLDR_ORIGINAL_CODE.md)。

`CRC32.updateBytes0(I[BII)I` 已通过来源核对、独立配对汇编及实际对象图验证。新的 **739 对象**汇编镜像在时区资源准备后执行，首次停点从 CRC32 诊断行 131173 前进至原版 CLDR locale provider 的类初始化缺口。**Main 尚未进入，完整原版、客户端和世界仍未完成。**

## 实现边界

- 原版 bootstrap Class 7688 `java/util/zip/CRC32`，UID 75327，声明为 `private static native int updateBytes0(int, byte[], int, int)`，无 Java Code。来源工具同时核对原版 `update`、`updateBytes` 和 `updateBytesCheck` 已选择的 Java-to-ASM 实现。
- 原版 native 将有效数组片段交给 CRC-32 计算；语义来源见 [OpenJDK 21 CRC32.c](https://raw.githubusercontent.com/openjdk/jdk/jdk-21%2B35/src/java.base/share/native/libzip/CRC32.c) 和 [zlib 1.2.13 CRC32](https://raw.githubusercontent.com/madler/zlib/v1.2.13/crc32.c)。固定版本参考文件的本机摘要随来源回执保留。
- `native/providers/crc32_update_bytes.asm.inc` 执行数组归属及范围检查、CRC 运算和 Java int 返回。只读 byte table 由构建工具生成；实际游戏路径使用汇编服务和现有汇编 heap-span 验证，不调用 Python、Rust、JVM 或 C CRC 库。
- 每次调用独享寄存器中的 CRC，表格保持只读。没有持久 Java 根、分配、回调或动态表初始化；保留当前显式、静止点非移动堆边界，不在读取片段期间自动收集。
- 入口复用已验证的原版 native trace-frame 生成规则。保留原版 Java 参数检查和 Checksum 分派，仅退休 `boom_m75327` 的一个明确诊断入口，其他 native 和未完成项继续明确停止。

来源工具为 `scripts/crc32-update-bytes-source.py`。Java 类型／方法／字段 ID、根表、原版 Code、只读堆形状和运行时 DLL 均未改写。

## 验证范围

- 61 组实际 ASM 组件检查：已知向量、空片段、带初值及增量 CRC、随机数据、offset／length、Java int 符号、非法指针、伪造内部对象头、错误数组类型、错误元数据，以及先前错误／pending 保留。参考计算仅在开发测试的 Python `binascii` 中执行。
- 8 个独立系统线程共调用汇编服务 1,024 次，结果及各自 Context 正确，全部线程结束后无堆锁遗留。此项是组件并发正确性验证，未证明游戏内多核加速或整体性能。
- native 新对象和诊断替换对象各做两次独立 ML64 汇编，完整 COFF 比较通过。739 对象图替换 1 个、增加 1 个、保留 737 个；465 个来源单元和 210 个 overlay 组件均唯一归属。
- 两个变更对象的完整 PE 材化及命名重定位闭包通过。native trace 入口／出口按真实运行时 DLL 导入 thunk 核对；原版 STE native 行已存在并保持 91,282 行。PE export 仍为 65,523 个，根数量保持原值。
- 当前编译器以 443 个 Rust／native 输入重新验证并构建，原有 442 个输入保持一致，仅增加 CRC32 汇编来源；22 项来源测试和 61 项 emitter 测试通过。

实际入口通过自动资源准备命令启动，两个时区文件按正确摘要复用。程序自然退出 86，System 为 `111`、Main 为 `000`、cleanup 为 7、native error 为 0，标准错误为空。九个代理的当前 clinit 状态仍为 `[2,2,2,0,0,0,0,0,0]`，不沿用资源准备前的九个全部初始化结果。

## 下一实际缺口

最新首次诊断行为 **11369**，category 5，目标为原版 Class **16759** `sun/util/cldr/CLDRLocaleProviderAdapter` 的 `boom_batch_initialize_16759`。该类的原版 `<clinit>()V` 是 UID **149674**。

外层 Context 为 kind `0xB001`、UID 67878、PC 1、depth 0、pending 0；对应 `ConcurrentHashMap.get(Object)` 中对 `Object.hashCode()` 的调用。这个外层位置不表示应重写 ConcurrentHashMap；下一步须沿实际初始化诊断补齐目标类及其闭包。

本轮没有验证完整原版、图形、世界或游戏内性能目标。其他 CRC32 native、CLDR 闭包、后续动态类、汇编 Vulkan 及退出资源 drain 仍按实际请求继续处理。

## 本机回执

忽略目录 `.boom/crc32-update-bytes-v863-a/` 保留：

- `source-a`、`machine-a`：原版声明、完整诊断退休逆变换、native 帧规则及两个配对对象。
- `component-b/verification.json`：61 组实际组件检查和 1,024 次并发调用。
- `compiler-current-a`：当前 443 输入编译器及 83 项针对性测试。
- `image-a`、`PE-b`、`run-a`、`native-observation-a.json`：739 对象链接、实际 PE、自动准备资源后的原版执行及报告。
- `next-source-a.json`、`final-verification-a.json`：下一原版缺口和统一核验。

首次 PE 检查将两个运行时导入误列为对象内定义而失败；修正为验证真实导入 thunk 后，在独立 `PE-b` 完成核对，保留原失败记录。组件测试的旧回执也按当时工具版本保留。来源、输入、存档和必要验证记录均保留；辅助进程隐藏窗口。
