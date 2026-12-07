# 汇编 Windows 熵源与实际原版调用

已用汇编实现原版 `sun.security.provider.NativeSeedGenerator.nativeGenerateSeed([B)Z`，并接入实际启动图。只读硬件观察确认：原版入口调用该方法处理 2 字节自检数组，返回 `true`，返回后堆锁为 0。程序越过原先缺失的 native 入口，停在下一个未接入的原版构造器。

**完整原版游戏、世界创建、Vulkan 游戏画面和游戏内多核/GPU/内存优化仍未完成。完整 DRBG 随机字节生成也尚未完成。**

## 实现和边界

游戏侧入口、数组检查、堆同步、系统调用和返回处理均为 x86-64 汇编。构建工具与测试生成器使用 Python，无窗口运行。原版 native 声明为 Class 15483、UID 141783、`private static native boolean nativeGenerateSeed(byte[])`，没有 Java Code；没有将它冒充成可翻译的 Java 方法。

上游 Windows 实现使用旧 CryptoAPI 获取系统随机数，填充数组，并以布尔值报告结果。[OpenJDK 21u native 源码](https://github.com/openjdk/jdk21u/blob/jdk-21.0.9%2B10/src/java.base/windows/native/libjava/WinCAPISeedGenerator.c)、[对应 Java 调用者](https://github.com/openjdk/jdk21u/blob/jdk-21.0.9%2B10/src/java.base/windows/classes/sun/security/provider/NativeSeedGenerator.java)。

本实现明确适配到 `BCryptGenRandom(NULL, buffer, length, BCRYPT_USE_SYSTEM_PREFERRED_RNG)`。该调用使用系统首选 RNG，返回 NTSTATUS；本实现按有符号成功状态映射为规范 Java 布尔值。[Microsoft API 文档](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptgenrandom)。

这不是逐指令重现旧 CryptoAPI：不会创建旧版 `J2SE` CSP 密钥容器，也不承诺相同随机序列。系统调用失败返回 `false`，由原版 Java 调用者继续处理；没有固定随机数据、伪造成功或 JVM 回退。

数组必须是当前正常堆中真实、存活、无引用前缀的 `byte[]`。实现从 arena 的实际块起点遍历，拒绝在普通载荷中伪造的数组头，再检查字节类型及长度。堆锁从成员检查保持到同步 CNG 调用结束，随后释放，防止数组在系统写入期间被回收。所有写入限定在数组载荷范围。

已有错误和 pending 异常保留。空数组经过真实系统调用；null 数组使用既有 Context 的空引用错误约定，结构错误明确失败。本轮没有声称完成所有 JNI 异常语义或并发 GC；持锁调用也不计作游戏多核优化完成。

入口复用原版类初始化和 native Trace 行，保留 native 调用深度与退出处理。本轮未新增类状态、Java Code、根单元、栈帧 ROM 或命名空间 ID。

## 验证范围

- 20 项受控调用使用真实 Windows CNG、当前汇编对象及已有汇编堆，覆盖空数组、不同长度、数组头与尾部保护、错误类型、引用前缀、伪造头、回收对象、非法参数、已有错误、pending 异常和深度上限。
- 另三个受控 OS 返回测试覆盖成功、信息状态和失败，并检查系统调用时锁被持有、返回后锁释放、布尔值正确。这些使用受控 OS peer，不记作真实 CNG 调用。
- 八项来源拒绝检查覆盖错误 UID、类与加载器、未选择类、重复 native、错误 Trace 行、非规范诊断及改动的上游来源文件。
- 以上测试使用受控类初始化和 Trace peer，均不代表完整游戏运行。生产 native 对象在测试中保持相同字节。

实际启动图由 557 个对象增加至 558 个：新增 native 对象、替换原诊断对象，保留 556 个对象。两个变更对象通过规范/实际汇编的完整 COFF 比较。

PE 逐段验证覆盖两个变更对象和十个保留对象；为定位下一个构造器，又完整验证一个保留诊断对象，共 13 个不同对象。其余对象的引用连接另行核对，未声称对全部 558 个对象重新逐段验证。

在隔离目录运行实际原版入口，自然退出 70，未超时；Main 标记为 `1/1/0`，清理标记 7，原生错误码 0，退出后持有监视器数 0。严格报告通过。额外的硬件执行断点观察到 native 真实返回 `true`、原版数组长度 2、Context 无错误/pending、堆锁已释放；没有记录随机载荷。

观察仅改变调试寄存器，没有改写游戏代码、Context 或 Java 数据。退出码 70 是下一处明确诊断，不能记作成功启动游戏。

## 下一处实际停点

| 项目 | 结果 |
| --- | --- |
| 原版类 | `sun/security/provider/SHA`，Class 15505 |
| 原版方法 | `<init>()V`，UID 141955 |
| 原版 Code | 22 字节，尚未接入 |
| 首次 Context | kind 20，UID 141955，PC 0，深度 25，pending 0 |
| 实际入口 | `boom_m141955`，跳至保留的构造器缺失诊断 |

下一步批量接入 SHA 构造器及实际摘要算法依赖，再验证原版熵源和 DRBG 的后续流程。`SeederHolder` CP 59 及其他 Lambda 边界仍按各自来源记录保留，尚未计作运行覆盖。

上一轮停点记录中的符号名已更正为 `boom_m141783`。此前记录的 native UID、类、CP、opcode、诊断行和执行结果保持原有含义；本轮直接从规范诊断入口验证了该符号。

## 本机回执

必要回执保留在忽略目录 `.boom/windows-entropy-v793-a`，不提交生成物。

| 回执 | SHA-256 |
| --- | --- |
| `source-a/verification.json` | `89e9d010350da6ce7e6c4cb495c3fde89290da7a05da9fcc46ceac3e65603b15` |
| `native-tests-b/verification.json` | `25c84c17f70ef06c55fab01f4d507473f86b5498b6349d89233bab3a81a1b990` |
| `image-a/verification.json` | `dd96069a31f810c1e08970307f839162fc39379c48149a76ed662dd62b76e420` |
| `PE-a/verification.json` | `35222a4b23693f5af09330cb1a3bb23fdb85098346c9f4fcd28b43f88f07c85c` |
| `run-a/strict-reports.json` | `42b752022c1690bb57e86bb3c14cf20bc14aa0e8256b300dffe3fd3b9de0c51d` |
| `native-return-a/verification.json` | `0931ff0527abbaa956828f30fe561c071b11929cb98de940c05002a0f44ac347` |
| `next-source-stop-a.json` | `c6222630ca1cc539bbbc45120656d8c99c89ff6d4209e0a54387c625e408ade8` |

此前旧产物删除被自动审批拒绝，理由为 `blocked by policy`。没有重试该删除或声称释放空间；当前输入和验证依赖保留。

前一轮：[DRBG 执行入口](DRBG_EXECUTION_STARTUP.md)。
