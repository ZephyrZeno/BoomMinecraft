# JNA 指针比较与接口分派

[上一版](JNA_UNION_POINTERS.md)在 `PointerType.equals(Object)` 退出。本次将这个方法及虚调用可能选中的 `Function.equals(Object)` 一起编入开发版。三次无账号启动都越过了原停止位置。服务端尚未就绪，未创建世界。

## 同一个方法引用可以被调用两次

`Function.equals` 分别读取两个对象的实际类型。两次调用都引用常量池第 78 项，原始字节码位置分别为 14 和 18。[链接检查](../scripts/original-retained-invocations-linked.py)按调用方法和字节码位置匹配原始指令、编译器绑定及可执行文件中的调用地址，确认两个位置分别指向同一个已提供的 `Object.getClass()` 入口。

| 调用方法 | 字节码位置 | 最终核对的目标 |
| --- | --- | --- |
| `PointerType.equals` | 18 | 复用 `PointerType.getPointer` 入口 |
| `PointerType.equals` | 44 | 新增 `Pointer.equals` 虚调用入口 |
| `Function.equals` | 14、18 | 复用原有 `Object.getClass` 实现 |
| `Function.equals` | 48 | 新增 `Map.equals` 接口调用入口 |

三张既有分派表共 1,974 条接收类型记录，指向 484 个不同的方法目标。18 个有可执行的方法体，其中 2 个带同步入口。其余 466 个仍保留诊断。逐行核对保证了未覆盖的接收类型不会误用其他类的实现。这些数字描述可执行文件的内容，实际运行不会遍历所有分支。

两组独立汇编的目标文件一致。开发程序已选入 95,171 个原始方法，含依赖库。[专项测试](../tests/original_retained_invocations_linked.py)覆盖遗漏或重复调用、声明和绑定不匹配、接收类型变化、错误行丢失等情形。305 项专项测试和 2,279 项回归测试通过，两组有重叠。

## 三次无账号启动

同一个 Windows x64 可执行文件以 `nogui` 运行 1.21.1 原版服务端入口，未读取账号资料，未使用 JVM 或 GraalVM 回退。

| 观察项 | 结果 |
| --- | --- |
| 主方法 | 三次均进入 `Main.main`，未正常返回 |
| 初始化成功的类 | 依次为 2,659、2,660、2,659 个 |
| 初始化失败的类 | 每次 2 个，上版每次 4 个 |
| 原生内存 | 每次跟踪到 153 次分配、153 次释放 |
| Java 监视器 | 每次退出时仍持有 0 个 |
| 退出 | 均自行退出，退出码 86，首条诊断和主方法诊断均为 64451 |

`VARIANT` 和 `VARIANT$ByReference` 的初始化错误均未再出现。两条剩余的类初始化错误仍指向 `ClassLoader.loadLibrary`。

新的退出位置在 `ThreadLocal.setInitialValue` 调用 `initialValue()` 时。原始诊断指向 `com.sun.jna.Structure$1` 的桥接方法（224230）。该方法还要调用返回 `Map` 的实现（224229）。下一轮将核对这两个方法与已有 `HashMap` 构造入口的连接。
