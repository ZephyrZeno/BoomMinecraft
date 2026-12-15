# JNA 指针引用的虚调用（v1061）

6 次独立运行 1.21.1 原版服务端 `nogui`，全部进入 `Main` 并越过[上轮的构造方法](JNA_COM_PROCESS.md)。新诊断为 `Native.setPointer(Pointer, long, long, long)`。进程均以 86 退出，尚未启动服务端或创建世界。

## 从原方法到运行时

- 用当前源码构建编译器，重译 `PointerByReference.setValue` 和 `Pointer$Opaque.setPointer`。两轮的汇编文本相同，非调试节、符号和重定位记录相同。后一个方法保留原版拒绝写入的异常路径。
- 原版构造方法在字节码位置 9 调用 `setValue`。该方法在位置 1 调用继承的 `getPointer`，在位置 6 按实际对象类型分派 `setPointer`。这两个新调用点复用已有表，合计保留 162 条接收者记录。
- 移除两个已实现方法的诊断占位，同步更新方法目录和栈帧信息。开发构建共选取 94,405 个 Java 方法，含 JDK 与库依赖。最终 EXE 新增 2 个目标文件，替换 3 个，共链接 1,238 个。

## 最终 EXE 检查

[调用路径校验](../scripts/original-call-path-linked.py)覆盖 9 个原始调用位置。计入已有的上游调用后，共检查 4 个调用点、3 张表和 166 条接收者记录。[方法入口校验](../scripts/original-dispatch-entries-linked.py)核对了 5 个指向实际汇编方法体的入口，另有 2 个子类重写仍指向诊断，方法目录中的对应位置为空。表中各分支的地址经过核对，实际运行只覆盖其中一部分。

## 实际停止位置

6 次运行的首个诊断均为第 138826 行，指向 JNA 5.14.0 的静态原生方法 `Native.setPointer`（方法 223855），没有 Java 方法体。最后记录的 Java 上下文为 `Memory.setPointer`（方法 223692）位置 6，该处调用 `boundsCheck`，不能用该位置推断它直接调用了原生方法。

每次 COM 初始化和清理均成功，JNA 原生内存分配和释放各 58 次，退出时没有未释放的分配或借用。124 项 Rust 测试和 1,689 项 Python 回归测试通过，包括[入口和占位检查](../tests/original_dispatch_entries_linked.py)。本轮未验证客户端、世界或游戏内性能。
