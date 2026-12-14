# Kernel32 代理定义与数组类查找（v1018）

Minecraft Java 版 1.21.1 的无账号 `nogui` 服务端已在汇编运行时中定义 JNA 的 `Kernel32` 代理。代理初始化为 `ReadFile` 查找参数类型时遇到 `byte[]`，目前停在 `Class.forName` 的数组查找路径。尚未调用 `ReadFile`，服务端未就绪。

## 从原版输入到汇编

[上一轮](JNA_SYMBOL_LOOKUP.md)记录了运行中请求定义的 `jdk/proxy2/$Proxy18`。本轮用自研后端编译这份类文件，保留 210 个方法的 19,345 字节原始 Code、10,929 个指令位置和 623 条异常处理记录的对应关系。初次生成与复编结果一致。链接后复核了 210 对方法入口与方法体、207 处继承字段读取和 19 个新增分派项。原始 Java 选择仍为 93,813 个方法、45,344 个类状态，生成类另计。

- [数组绑定工具](../scripts/generated-array-bindings.py)从完整的类加载器目录解析数组及组件，核对原始类、编译目录、定义加载器和模块。当前代理用到 `byte[]`、`char[]`、`Class[]`、`Object[]`、`WinNT$HANDLE[]`、`Wincon$INPUT_RECORD[]`。
- [编译器](../src/compiler/derived_arrays.rs)分别检查数组的 Java 类型标识、验证类型和存储表示。即使字节与字符在操作数栈上都用整数，也必须保留不同的数组类及元素宽度。引用数组沿用组件的定义加载器。
- [接口归档工具](../scripts/generated-interface-archive-source.py)核对 JNA 5.14.0 两个原始 JAR 的类身份、继承顺序与已有成员记录，接入 11 个接口的原始类定义。保留各自来源和归档清单，不预设初始化结果。

本次替换 85 个目标文件，新增 14 个，链接总数为 1,150。复核最终映像中的引用、1,121 条定义记录和 695 个新增持久根槽位，其中字符串占 486 个，普通静态区占 208 个，类模块与加载器目录占 1 个。仍保留 48 个待接入的提供者方法，这个数只描述当前构建的该类依赖。

## 如何定位当前停点

1. 六次独立的正常进程都进入原版服务端 `Main`，命中一次系统函数查找。此前 19 个具名生成类均已初始化，新代理的定义已提交，静态初始化状态为 3。进程均以 70 退出，系统库和受管原生内存的存活数归零。最终上下文位于 OSHI 的 `WindowsHardwareAbstractionLayer.createProcessor()`，该方法已编译。
2. 另两次仅观察项目自己启动的诊断进程。两次最早的类型 20 记录都来自 [汇编类查找入口](../native/kernels/class_lookup_builtin64.asm.inc) 的 `boom_java_class_lookup_builtin`，上下文指向代理的 `<clinit>`（方法 550370）。该记录早于上述 OSHI 调用者的退出记录。
3. 原始指令和链接后的汇编表明，记录里的 PC 108 负责加载常量池第 1085 项 `[B`，即 `byte[]`。PC 113 才调用 `Class.forName(name, false, loader)`。该调用沿用前一个字面量写入的位置。加载器来自代理类的 `getClassLoader()`，此判断来自代码与绑定记录。
4. 编译时已经把 `[B` 关联到引导加载器的类型 53660。运行时的 `jfn_g_array_check` 仍将非引导加载器发起的数组查找直接转入 `jfn_unbound`。下一步要按组件类型和加载器委派规则查找现有数组类，验证返回的类身份，同时保留未支持请求的诊断。

[编译器测试](../src/compiler/derived_emit_tests.rs)所在的 Rust 测试集通过 124 项。Python 测试覆盖 128 个测试模块，共 1,135 项，含[数组校验](../tests/generated_array_bindings.py)和[接口归档](../tests/generated_interface_archive_source.py)。另对 11 个真实接口的校验输入做了 121 次独立破坏性变更，全部被拒绝，原始输入未改动。

本轮只验证到上述启动位置。完整世界创建、客户端、汇编 Vulkan 出图、启动器全流程和游戏内多核性能均未获整体验证。
