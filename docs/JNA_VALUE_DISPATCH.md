# JNA 指针取值与继承调用（v1036）

[上一轮](JNA_SCALAR_LOAD.md)服务端停在 `Pointer.getValue()`，原生标量读取次数为零。接入取值路径后，7 次无账号 `nogui` 实跑中有 6 次进入原版 `Main`，每次都通过汇编读取了一个 int，随后停在 `NativeMappedConverter.fromNative()`。尚未完成服务器启动或世界加载。

## 两种退出情况

- **6 次在 Main 内退出**。进程首次诊断与主线程记录都是 138751，指向方法 223943，退出码 86。Windows 版本检查返回 1。每次 `getInt` 成功 1 次，其余标量读取为 0，无拒绝。原生内存分配与释放各 47 次，清理后没有存活分配或租约。
- **1 次在 Main 前退出**。退出码 70，定位到 `MethodHandles$Lookup$ClassDefiner` 的方法 47313、字节码位置 57，调用 `JavaLangAccess.defineClass`。与此前相同，`FieldOrder` 和 `Kernel32` 的类定义未完成。该次没有标量读写，偶发退出原因待定位。

## 链接和调用核对

本批接入 60 个原始 Java 方法，含 12 个类初始化器和 12 个构造器，共 3,697 字节、1,584 个字节码位置。最终程序含 1,180 个目标文件，选入 94,032 个 Java 方法，包含 JDK 和依赖库。新增 465 个静态字段和 93 个需跟踪的引用位置，其中有 81 个引用字段和 12 个类初始化失败记录。

[调用核对工具](../scripts/original-dispatch-callers-linked.py)从调用方常量池沿原始父类链查找声明，核对方法槽位、签名、字节码摘要和实际调用地址。核对了 76 处调用，其中 9 处使用继承声明。新接入的 50 个分派入口使用 31 张表，保留全部 56,042 行。运行时是否走到各个分支需要单独观察。

8 处继承调用解析到已接入的 `XID.isNone`。另 1 处从 `WinNT$HANDLE` 解析到 `PointerType.equals`，仍指向诊断 64445。新增的 11 个未实现构造器入口也保留明确诊断。相关[回归测试](../tests/original_dispatch_callers_linked.py)已随 141 个模块的 1,322 项 Python 测试通过。

## 下一步

`NativeMappedConverter.fromNative()` 的 12 字节原始方法已生成汇编和目标文件。位置 6 的接口调用可复用已有的 `NativeMapped.fromNative` 分派表，仍需补齐调用入口、链接并复跑。客户端、世界、一键启动和游戏内多核、GPU、内存收益均待验证。
