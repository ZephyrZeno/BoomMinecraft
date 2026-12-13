# RSA 签名构造器与服务端启动验证（v976）

本轮将 14 个 RSA 签名构造器接入 Windows x64 汇编镜像。九次无需账号的独立启动中，三次进入了原版 `main(String[])`，
随后停在签名验证的初始化步骤。其余六次在进入主方法前停止。完整服务端仍未启动，也没有创建世界。

## 启动现场

| 进程 | 主方法标志 | 首个停止位置 | 退出码 |
| --- | --- | --- | --- |
| A、B、C、D、H、I | `0/0/0` | `MethodHandles$Lookup$ClassDefiner.defineClass`，方法 47313，位置 57 | 70 |
| E、F、G | `1/1/0` | `SignatureSpi.engineInitVerify`，方法 57133，位置 24，诊断行 53556 | 86 |

九个进程使用同一个开发镜像和独立的工作目录，均完成了 `System` 初始化。开发堆上限为 512 MiB。
[入口汇编](../native/entry/game_main.asm.inc)的三项标志分别记录主类初始化、调用主方法和主方法正常返回。
没有进程记录到主方法正常返回。各进程的清理标志均为 7，原生错误字段为 0。测试未使用 JVM 回退或登录会话。

诊断行对应的目标是 `sun.security.rsa.RSASignature.engineInitVerify(PublicKey)`，方法编号 142822。
它的 25 字节方法体尚未接入。调用方 `SignatureSpi` 的双参数重载已有实现。
[依赖扫描](../scripts/original-entry-call-batch.py)从目标方法出发，找到包括它在内的 14 个待翻译方法，首层依赖为
`RSAKeyFactory.toRSAKey` 和 `RSASignature.initCommon`。扫描记录了 75 个调用位置，仍有虚调用、接口调用和其他待解析项。

## 从停点定位到同一组构造器

[上一版](SHA384_INITIALIZATION.md)曾在 `RSASignature$SHA384withRSA.<init>()V` 入口停止。
[选择器](../scripts/original-forwarding-constructor-source.py)先比对实际镜像里的诊断入口、原始类和方法体的摘要，
再读取 `java.base` 中的构造器字节码。它识别加载接收者、字符串常量、静态引用和整数后调用父类构造器的序列，
同时检查字段声明和直接父类。字符串常量支持 `ldc` 和 `ldc_w` 两种编码。

这次匹配了 13 个子类和一个共用的 `RSASignature` 父类构造器。父类接收字符串、`ObjectIdentifier` 和整数三个参数。
原始方法共 210 字节，覆盖 107 个字节码位置。自研后端生成 14 个入口和 14 个方法体，逐方法汇编与合并后的对象均经过独立复核。
这些实现替换了 14 个构造器诊断入口。待实现构造器目录还剩 40,442 项，其中包括启动时可能用不到的方法。

## 链接与回归检查

- 镜像复用 1,031 个对象，替换 3 个并新增 2 个。选中的原始方法达到 93,241 个，类状态仍为 45,319 个。普通静态根保持 73,187 个。
- [镜像校验器](../scripts/forwarding-constructor-linked-source.py)核对 14 个调用入口、参数和 13 个 `AlgorithmId` 静态引用的地址。父类构造器对 `NoSuchAlgorithmException` 的捕获覆盖字节码区间 `[9, 17)`，处理入口在位置 20。
- 对真实镜像的只读视图逐字节模拟 1,744 处修改，校验器全部拒绝。[新增回归测试](../tests/original_forwarding_constructor_source.py)覆盖来源不一致、父类缺失、静态根别名、异常表和构造器参数损坏等情况。共运行 550 项测试，全部通过。

## 动态类定义的独立诊断

另用上一版镜像做了四次诊断，仅在错误发生后记录类定义请求。其中两次停在旧构造器，另外两次分别取得了 1,098 和 1,061 字节的类文件。
两份文件均未命中已有的 104 个模板。[自动翻译器](../scripts/compile-lookup-flow-batch.py)分别生成了方法和初始化对象，共 4 个对象文件。
[参数检查](../scripts/lookup-flow-reference-operands.py)按原始字节码核对 16 个预留槽中的 56 次调用。

这些对象按上一版镜像生成，尚未链接进本轮镜像。正常运行只记录到停止位置，无法据此断言它遇到了相同的类文件。
下一步需要在当前镜像上复核请求，同时接入验签初始化的依赖。客户端、世界创建、启动器完整流程、汇编 Vulkan 游戏渲染和游戏内多核性能仍待验证。
