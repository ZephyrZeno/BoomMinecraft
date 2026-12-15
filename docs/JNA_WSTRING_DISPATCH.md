# JNA 宽字符串转换与接口分派（v1068）

6 次独立的 1.21.1 服务端无账号 `nogui` 测试都进入原版 `Main`，越过[上轮的字符串转换停点](JNA_ARGUMENT_MAPPER.md)。本次未复现进入主方法前的类定义错误，原因仍待查。

每次均在 `NativeString.<init>` 的字节码位置 66 调用 `Pointer.setWideString` 时以 86 退出。实际分派目标为 `Memory.setWideString`，主线程与进程首个诊断都指向第 138748 行。服务端尚未就绪，未创建世界，也未运行客户端。

## 调用路径

`WString.toString()`（方法 224341）已从待处理入口改为原始方法体。最终 EXE 中核对了 `Function.convertArgument` 位置 317 到虚调用入口的指令、接收类型 26998 的方法指针，以及新方法位置 1 的字段读取。当前编译选择包含 94,409 个原始 Java 方法，涵盖 JDK 和依赖库。

- [分派表校验](../scripts/original-runtime-dispatch-source.py)保留普通虚调用和接口调用各自的表、调用指令与类型约束。两张表都解析到同一 `Object.toString` 声明，原始 47,854 行相同，各自还保留 5,870 个运行时生成的接收类型。另一个接口表包含 39 行。
- 3 张表共核对 107,487 行、189 个调用入口和 245 个已链接的调用位置。未选入的调用方另有 4 个位置，未计入这 245 个。
- [混合目标校验](../scripts/original-dispatch-entries-linked.py)逐一检查 5,625 个不同方法入口。其中 1,220 个直接跳转，6 个使用同步包装，4,399 个保留诊断。前两组中有 88 个原始方法的直接调用与方法句柄就绪状态不同，已对照上一版记录排除，方法句柄就绪项为 1,138 个。

## 验证范围

1,258 个目标文件中新增 1 个、替换 3 个。4 个改动文件均完成双份汇编比对，连同保留的分派表文件，检查了 1,079,964 处重定位。1,740 项 Python 回归测试通过，覆盖[接口表的独立性](../tests/original_related_virtual_calls.py)和[生成方法、原始方法及诊断入口的区分](../tests/original_dispatch_entries_linked.py)。

每次均完成 OleAuto 代理初始化，读回非空接口指针，创建并释放 WMI 定位器。原生内存分配和释放各 60 次，退出后未留存分配或借用。尚未验证 Windows 已执行 `SysAllocString` 或完成 WMI 连接。

## 宽字符串写入

自动翻译器已生成 `Memory.setWideString` 和 `Pointer.setWideString` 的汇编，合计 35 字节、23 条原始 Java 指令。两份目标文件比对通过，13 个外部引用中 12 个已能解析。剩下的 `Native.setWideString`（方法 223856）没有 Java 方法体，需要汇编运行时实现。两个新方法均未链接进本轮运行的程序。
