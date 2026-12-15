# JNA 联合体字段顺序与服务端启动

Windows x64 上的 Minecraft Java 版 1.21.1 服务端开发程序用 `nogui` 运行了 6 次。5 次进入原版 `Main.main`，都越过[上轮](JAVA_STACK_BUDGET.md)缺少的 `Union.getFieldOrder()`，在初始化 Windows 的 `VARIANT` 类型时退出。另 1 次在调用主方法前退出。6 次均自然退出，退出码 70，没有打开世界。测试未读取账号，也未使用 JVM 或 GraalVM 回退。

## 两处停止位置

| 运行次数 | 原始记录 | 核实结果 |
| ---: | --- | --- |
| 5 | `WmiQuery.enumerateProperties` 在字节码位置 212 返回错误 | `VARIANT` 和 `VARIANT.ByReference` 保存的初始化错误都指向 `OaIdl.DATE()`。构造方法表第 30736 号槽仍指向未实现处理入口，方法编号为 227592 |
| 1 | `MethodHandles.Lookup.ClassDefiner.defineClass` 在位置 57 返回错误 | 服务端入口类初始化提前中止。此问题仍会间歇出现 |

构造方法的原始字节码调用了已接入的 `Structure()`。下一步是翻译 `DATE()`，核对反射调用表，再从原版入口验证。上表区分了退出时的外层调用与类初始化保存的错误，未推断两者直接相互调用。

进入主方法的 5 次运行各读取并释放了一条 WMI 记录，原生内存分配和释放均为 67 次。提前退出的 1 次各为 43 次。6 次关闭和解绑均返回 0，登记的原生存活块均归零。**进入主方法的 5 次退出报告仍各有 1 个 Java 监视器**，异常路径的清理需要继续检查。

## 编译和校验范围

- 自研后端接入 5 个原始方法，覆盖 234 字节、104 个字节码位置。除 `Union.getFieldOrder()` 外，复用的分派表还需要 `LibC.Statvfs` 和 `LibC.Sysinfo` 的两个 `getFieldList()`，以及后者的构造方法和类初始化方法。这些依赖已链接，未宣称本次 Windows 运行执行了所有分支。
- 当前服务端及依赖库共选入 94,481 个原始方法。校验了 `Structure.fieldOrder()` 的调用入口和 706 行接收者记录，以及新增方法内 14 处调用所用的 7 张表、12,676 行记录。
- [静态字段校验](../scripts/original-static-int-linked.py)从原始类文件和常量池还原 `SIZE`、`PADDING_SIZE` 的 4 次读和 1 次写，核对最终程序的指令位置、字段表、存储地址和跨类初始化顺序。范围限于同一加载器中直接声明的非 volatile 静态 `int` 字段。
- [增量汇编](../scripts/assemble-java-stack-budget.py)复用已经验证的 523 个栈检查模块与公共检查函数，新增 5 处检查。链接共用 1,275 个目标文件，保留 1,268 个，替换 5 个，新增 2 个。最终程序重新核对了 531 个模块、10,098,500 处重定位和全部 114,371 处栈检查。
- 1,993 项回归测试通过，含[静态字段](../tests/original_static_int_linked.py)和[栈检查复用](../tests/java_stack_budget.py)。开发验证限制在单个逻辑核上，未进行游戏内多核、Vulkan 或内存性能测量。

本次结果仅覆盖无账号服务端开发入口。完整服务端、世界创建、客户端画面和启动器的一键启动仍待验证。
