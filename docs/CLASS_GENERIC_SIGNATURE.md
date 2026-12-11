# Class 泛型签名查询 / Class generic signatures

## 当前结果 / Current result

`java.lang.Class.getGenericSignature0()` 已由自研汇编原生服务执行。真实原版调用取得了
Log4j `TypeConverters$BigDecimalConverter` 类文件中的完整 `Signature`，并保持调用方
Context 不变；没有使用 JVM、GraalVM、OpenGL 回退或固定返回值。

The custom assembly runtime now implements `Class.getGenericSignature0()`. An
actual original caller obtained the complete classfile signature of Log4j's
`TypeConverters$BigDecimalConverter`, with its caller Context preserved. No JVM,
GraalVM, OpenGL fallback, or hard-coded result was used.

**这不是完整原版启动。** 本次汇编开发入口继续到新的 MethodHandle 原生运行时边界后退出；
`System` 阶段为 `1/1/1`，`Main` 为 `0/0/0`，自然退出码为 `70`，清理标志为 `7`。
客户端、世界创建、Vulkan 游戏渲染、游戏多核/GPU/内存性能以及玩家启动器验收均未完成。

**This is not complete vanilla startup.** The assembly development entry advances
to another MethodHandle runtime boundary: `System = 1/1/1`, `Main = 0/0/0`, natural
exit `70`, cleanup flags `7`. Client/world startup, Vulkan game rendering,
game-level multicore/GPU/memory performance, and player-launcher acceptance remain
unverified.

## 实现 / Implementation

- [查询目录生产器](../scripts/class-generic-signature-source.py)从真实 Classfile 的
  **类级** `Signature` 属性读取 UTF8 常量，保留 modified-UTF8 解码后的全部 UTF16 单元。
  字段或方法的同名属性不会被当作类签名。
- [汇编服务](../native/providers/class_generic_signature.asm.inc)检查实际 Class 镜像、
  类型容量、目录行、String 布局和堆绑定，再分配新的非驻留 String 与 byte[]。
  紧凑字符串根据实际单元选择 Latin-1 或 UTF16，不解析泛型语法、不解析签名中的类型，
  也不初始化被查询的类。
- 已限定的无属性类、数组和基本类型返回 NULL；元数据缺失保留显式错误。
  存在但为空或语法不正确的签名仍交给原版 Java 反射解析器处理，不伪装成无属性。
- 同名类按实际 loader-qualified TypeID 分开。未来生成类追加必须经过完整追加目录检查；
  变换、重定义或旧 Classfile 改变需要失效并重建目录。

The [source producer](../scripts/class-generic-signature-source.py) reads only the
class-level `Signature` attribute from actual class bytes. The
[assembly service](../native/providers/class_generic_signature.asm.inc) validates
the canonical Class mirror and current metadata/heap bindings before allocating
a fresh, non-interned String and byte array. Exact UTF16 units are preserved;
compact strings use Latin-1 only when every unit fits. Signature grammar parsing,
type resolution, and queried-Class initialization are left out of this native
query, as required by its role.

Qualified absence, primitives, and arrays return NULL. Unavailable metadata stays
an explicit failure; present empty or malformed grammar is retained for the
original reflection parser. Loader-qualified identities remain distinct. New
generated classes require a complete append; transformed or redefined existing
classes invalidate the previous directory.

## 验证范围 / Verification scope

| 项目 / Check | 本轮结果 / Result |
| --- | --- |
| 完整类型目录 / Complete type directory | 116,146 行；59,790 份已限定 Classfile |
| 目录状态 / Directory states | 15,456 有签名；100,548 已限定 NULL；142 元数据未覆盖 |
| 源码回归 / Portable source regressions | 16 套、189 项通过 |
| 新原生服务 / New native service | 64 项通过，使用实际汇编堆，Class/Trace 同伴受控 |
| 并发分配 / Concurrent allocations | 8 工作线程、1,024 次不同 String 分配通过；非游戏基准 |
| 汇编与链接 / Assembly and linkage | 2 个独立重建单元的完整 COFF 相同；828 个链接对象 |
| PE 核对 / PE checks | 改动对象和命名重定位闭包通过；目录与 UTF16 数据逐字节匹配 |
| 编译工具 / Build-time compiler | 当前 446 个输入核对、相关 Rust 测试和隐藏构建通过；工具二进制未变 |
| 原版执行 / Original execution | 原有 12 个代理仍全部实际定义、初始化；已越过旧缺失原生方法停点 |

The portable tests validate raw attributes, modified UTF8, empty versus absent
signatures, loader separation, corrupted input, and append/invalidation boundaries.
Native tests use the production query object and assembly heap with controlled
Class/Trace peers. Their 8-thread allocation check is **not a Minecraft performance
claim**. The separate owned-process hardware observation confirms a real canonical
Class and returned String without writing guest code, Java data, or Context.

## 下一处边界 / Next boundary

实际首个错误写入位于 `mhci_service`；外层保留的原版调用是
`MethodHandleAccessorFactory.newFieldAccessor`，UID `116802`、PC `63`，此 Java
方法已在当前执行闭包中。不能把保留的调用方 PC 当成缺失 Java 方法的证据。
后续应补齐相应 MethodHandle 原生初始化能力，并继续用原版入口验证。

The next actual first error writer is `mhci_service`. The retained original
caller is the already-selected `MethodHandleAccessorFactory.newFieldAccessor`,
UID `116802`, PC `63`. This is not evidence of a missing Java method body. The
next task is to extend the relevant MethodHandle native initialization protocol
and re-run the original entry.

本轮保持 Java ID、命名空间、原版 Code 选择、已有分派接收者集合和持久根不变。
测试与回执保留在忽略的 `.boom/class-generic-signature-v879-a`，不提交生成产物。

Java IDs, namespace, original Code selection, existing receiver cases, and
persistent roots are unchanged. Local evidence stays in ignored
`.boom/class-generic-signature-v879-a`; generated outputs are not committed.
