# 联合体指针构造方法

[上一版](JNA_POINTER_FORWARDING.md)在 `OaIdl$DECIMAL$_DECIMAL1(Pointer)` 停止。本轮将 5 个同类构造方法编入 Windows x64 开发版。三次无账号测试均越过原停止位置，随后在读取 Windows 系统信息时因缺少 `PointerType.equals(Object)` 退出。服务端尚未就绪，未创建世界。

## 保留原始调用顺序

[构造方法分析](../scripts/jna-default-constructor-batch.py)从类文件读取常量池和字段声明。每个构造方法都先把指针传给 `Union(Pointer)`，再把原始字段名传给 `Union.setType(String)`，最后通过虚调用执行 `read()`。本批次的 5 个接收类均解析到 `Structure.read()`。其他接收类仍按完整的虚调用表分派。

| 类名（省略共同前缀 `OaIdl$`） | 选中的字段 |
| --- | --- |
| `DECIMAL$_DECIMAL1` | `signscale` |
| `DECIMAL$_DECIMAL2` | `Lo64` |
| `ELEMDESC$_ELEMDESC` | `paramdesc` |
| `TYPEDESC$_TYPEDESC` | `hreftype` |
| `VARDESC$_VARDESC` | `lpvarValue` |

[链接验证](../scripts/jna-default-constructor-linked.py)按方法和字节码位置核对最终程序。5 个构造方法共包含 5 次父类调用、5 次字段名加载和 10 次虚调用。其中 2 个虚调用入口已存在，另补 8 个。核对了两张表的全部 746 条记录，保留其他接收类的覆盖方法与诊断入口。

原始方法总数从 95,164 增至 95,169，含依赖库。对 107 个待处理的 JNA 指针构造方法，另有 84 个指令序列不同，18 个缺少完整的父类依赖。它们仍保留诊断。方法总数不代表游戏完成率。

## 三次无账号启动

三次使用相同的可执行文件和原版 1.21.1 服务端 `nogui` 入口，均进入 `Main.main`，随后自行退出，退出码均为 86。未使用 JVM 或 GraalVM 回退，未读取登录信息。

| 观察项 | 每次运行的结果 |
| --- | --- |
| 类初始化 | 2,658 个成功，4 个失败 |
| WMI 记录 | 读取 1 条，释放 1 条 |
| 跟踪的原生内存 | 分配 135 次，释放 135 次 |
| 退出时仍持有的 Java 监视器 | 0 个 |

三次运行的首条诊断和主方法诊断均为 64445。已核对可执行文件中的诊断入口和原始类文件，定位到 `com.sun.jna.PointerType.equals(Object)`（方法 224119）。外层异常出现在 `WmiQuery.enumerateProperties` 的字节码位置 212。`Structure.readField` 在位置 185 调用 `Object.equals`。下一批编译请求包含 `PointerType.equals` 和可能参与分派的 `Function.equals`。两者尚未接入。

[测试](../tests/jna_default_constructor_batch.py)覆盖错误字段、虚调用顺序改变、缺失调用及分派目标变化。293 项专项测试与 2,267 项回归测试均通过，两组有重叠。尚未验证客户端、世界和游戏内性能。
