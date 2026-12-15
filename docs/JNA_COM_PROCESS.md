# COM 进程初始化与 JNA 指针写入（v1060）

6 次独立运行 1.21.1 原版服务端 `nogui` 入口，都进入 `Main`，完成 Windows COM 的线程和进程初始化。随后，JNA 在创建指针引用时遇到未接入的 Java 方法。6 次进程均以 86 退出，服务端尚未就绪，未创建世界。

## 进程初始化

[构建工具](../scripts/jna-com-process-source.py)核对原始 `WmiQueryHandler.initCOM()Z` 字节码位置 47 的接口调用、Ole32 声明和[上轮两次独立观测](JNA_COM.md)。[汇编实现](../native/providers/jna_com_process.asm.inc)目前只支持该调用的九个实参，按顺序为 `null, -1, null, null, 0, 3, null, 0, null`。

入口线程必须已成功初始化 COM。汇编核对库、函数地址、数组布局和整数类型，在保留库引用的同时释放锁，用 Win64 调用约定执行 [CoInitializeSecurity](https://learn.microsoft.com/en-us/windows/win32/api/combaseapi/nf-combaseapi-coinitializesecurity)，把实际 HRESULT 传回原方法。其他参数组合、工作线程和通用 COM 调用仍未覆盖。

## 实测结果

- 最终 EXE 链接 1,236 个目标文件，其中替换 2 个。校验了两份独立汇编结果及三个 Ole32 具名导入。
- 6 次运行中，每次 `CoInitializeEx` 和 `CoInitializeSecurity` 各调用一次，均返回 0。退出前在同一线程调用一次 `CoUninitialize`。每次 JNA 原生内存记录均有 58 次分配和 58 次释放，退出时没有未释放的分配或借用。
- 1,683 项回归测试通过，包括[实参、入口报告与错误返回检查](../tests/jna_com_process_source.py)。本轮验证使用开发构建，无需账号。

## 下一处缺口

6 次运行的首个诊断均在 `PointerByReference.<init>(Pointer)` 的字节码位置 9。对照两次运行和原始类文件，缺失目标为 `PointerByReference.setValue(Pointer)`（方法 229445）。

自动翻译器已为该方法和 `Pointer$Opaque.setPointer(long, Pointer)`（方法 224104）生成汇编，覆盖 22 字节原始代码、12 个指令位置。两轮独立汇编的非调试节、符号与重定位记录一致。COFF 文件还包含时间戳和调试路径，整文件并不相同。18 个外部符号中有 16 个可用，尚缺 `getPointer` 的继承方法解析和 `setPointer` 的虚调用分派。两个候选方法均未链接进上述 EXE，也未计为已执行。
