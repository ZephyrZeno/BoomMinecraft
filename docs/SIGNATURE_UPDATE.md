# 从 RSA 验签数据更新到 Gson 方法调用（v978）

本轮服务端汇编镜像在 8 次独立启动中有 2 次进入原版 `main(String[])`，越过[上次的验签停点](SIGNATURE_VERIFICATION.md)，
随后在 Gson 类型查找时停止。另 6 次在进入主方法前停于动态类定义。完整启动和创建世界仍未完成。

## 启动现场

| 常规进程 | 主方法标志 | 首次停止的位置 | 退出码 |
| --- | --- | --- | --- |
| C、G | `1/1/0` | `ConcurrentHashMap.get`，方法 67878，字节码位置 1，诊断行 63694 | 86 |
| A、B、D、E、F、H | `0/0/0` | `MethodHandles$Lookup$ClassDefiner.defineClass`，方法 47313，字节码位置 57 | 70 |

所有进程均通过[开发入口](../scripts/launch-assembly-entry.py)自动准备资源，使用相同的 Windows x64 程序和各自的工作目录。
[三个入口标志](../native/entry/game_main.asm.inc)依次记录主类初始化、主方法调用和正常返回。
八次常规运行均完成 `System` 初始化，清理标志为 7，原生错误字段为 0，开发堆上限为 512 MiB，最高用量约 106.6 MiB。
测试未使用 JVM 回退或登录会话。

## 怎样从一个停点找到同组方法

上轮停止时，`Signature$Delegate` 正在调用 `RSASignature.engineUpdate(byte[], int, int)`。
[分派扫描器](../scripts/original-entry-dispatch-batch.py)先核对原始方法体、调用位置和常量池引用，找出在分派表中指向该实现的接收者。
再检查同一调用类中的其他重载，以及本轮指定的关联方法 `engineVerify`。
调用方必须包含对应的字节码指令，候选方法必须由相同实现类声明，并与原始方法签名一致。

扫描器找到了三个 `engineUpdate` 重载及一个 `engineVerify` 实现。沿可直接确定的调用继续查找后，
共得到 16 个方法和 65 处调用，与本轮编译清单逐项一致。新旧镜像中的 4 张相关分派表共 372 条记录均通过核对。
记录显示有 14 种接收者可以使用这些方法，实际运行仍由汇编分派逻辑选择目标。

## 镜像与回归验证

- 16 个方法共含 1,003 字节原始字节码。独立翻译的入口和方法体均与组合汇编一致，连同 13 个调用点共生成 45 个过程。
- 镜像包含 1,042 个对象文件。本轮新增 3 个，替换 5 个，接入 1 个构造器和 7 段异常处理范围。13 个调用点使用 12 张分派表，保留全部 991 条记录。
- 另有两个提供方的 `getPublicExponent` 和四个直接依赖已生成汇编。这组方法尚缺三个类的运行时状态，未接入本轮镜像。
- [新增测试](../tests/original_entry_dispatch_batch.py)覆盖重载、不同接收者、重复依赖、方法体或调用位置不符等情形。584 项测试全部通过。
  对可执行文件内存副本的 4,884 次单字节改动均被验证程序识别。

## 下一处调用

诊断行 63694 指向 `com.google.gson.reflect.TypeToken.hashCode()`。调用方 `ConcurrentHashMap.get` 已经接入。
该目标有 5 字节原始字节码，直接调用扫描只找到它本身。分派扫描增加关联方法 `equals` 后，还找到了
`TypeToken.equals`、`$Gson$Types.equals` 和 `$Gson$Types.equal`。
这四个方法的 324 字节原始字节码已经生成汇编，两次独立汇编的 COFF 内容一致。
还有 3 个分派调用点需要补齐，两个 `TypeToken` 诊断入口仍在当前镜像中。

## 单独检查动态类定义

另做了 3 次诊断启动，使用仅在定义失败后记录请求的汇编组件。两次停在同一处 Gson 调用，
另一次捕获到 1,098 字节的 `java/lang/invoke/LambdaForm$MH` 类文件。
这份文件与 v976 观察到的一份请求逐字节相同，在现有 104 个模板中没有匹配项。
六次停在动态类定义的常规进程没有保存所请求的类文件，无法确认它们是否都需要这一模板。

[批量编译器](../scripts/compile-lookup-flow-batch.py)已根据这份请求生成方法和初始化支持两个对象文件。
[链接计划](../scripts/lookup-flow-link-plan.py)为它分配了 8 个槽位。
[参数检查](../scripts/lookup-flow-reference-operands.py)按原始字节码核对了 32 次调用和 184 次参数传递。
新模板尚未链接或执行。客户端画面、启动器全流程、汇编 Vulkan 游戏渲染及游戏内多核性能仍待验证。
