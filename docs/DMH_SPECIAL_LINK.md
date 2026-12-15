# 将双精度动态调用接入服务端

[上一轮单独验证的动态方法](DMH_SPECIAL_DOUBLE.md)已链接到 Windows x64 开发版服务端。三次无需账号的 `nogui` 测试均进入原版 `Main`，随后以退出码 70 结束。服务端尚未就绪，也未创建世界。

## 实测停点

原版仍在枚举 Windows 管理信息的属性时退出。两个 JNA `VARIANT` 类的初始化记录都指向 `MethodHandles$Lookup$ClassDefiner.defineClass` 的字节码位置 57。仅凭这一处无法判断是哪一个动态类。

另外三次诊断仅替换了定义失败后的记录代码。三个进程都留下了相同的 809 字节类文件，现有 112 个模板均不匹配。诊断中的原始类字节和调用参数仅归属于诊断进程。

| 诊断时点 | 请求的动态类和方法 | 调用深度 |
| --- | --- | --- |
| [接入前](JNA_DEFAULT_CONSTRUCTORS.md) | `LambdaForm$DMH.invokeSpecial(Object, Object, Object)D` | 121 |
| 接入后 | `LambdaForm$BMH.reinvoke(Object, Object)D` | 114 |

新方法在位置 4 读取 `BoundMethodHandle$Species_L.argL0`，将其转换为 `MethodHandle`，在位置 13 调用 `invokeBasic(Object)D`，位置 16 返回双精度结果。[绑定方法校验器](../scripts/derived-lambdaform-bound-typed-source.py)目前只接受对象、整数和空返回值。下一步需在翻译、调用签名和引用表中保留这个双精度值。调用深度的差值不能用来估计还缺多少方法。

## 链接与验证

- [组件选择](../scripts/hidden-stack-guard-selection.py)先核对原始汇编对应的对象，再更新栈保护和链接位置。保留共用的栈检查过程，在 8 个动态类位置分别增加入口及初始化方法，共 16 处栈检查。
- [元数据生成](../scripts/lookup-special-double-metadata.py)更新类查询、栈帧、方法表和初始化记录。链接后复核 73,722 个普通静态引用位置及新增的类数据和初始化失败记录。
- [链接检查](../scripts/lookup-field-flow-linked.py)对照原始字节码位置，检查 24 处调用、8 份调用签名、入口地址和最终机器码。共链接 1,279 个目标文件，复核 72 个变更组件和 114,912 处 Java 栈检查。
- 开发回归共 2,060 项通过，包含[集成测试](../tests/special_double_integration.py)和[诊断记录测试](../tests/lookup_hidden_request_envelope.py)。三次常规测试的原生内存记录均为 67 次分配和 67 次释放，异常退出时仍各有一个未释放的 Java 监视器。

测试使用自研汇编后端，没有 JVM 或 GraalVM 回退。尚未验证完整客户端、Vulkan 画面、启动器端到端启动或游戏内多核性能。
