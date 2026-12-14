# JNA 系统库引用与两条原版调用链（v1016）

本轮从[类型转换注册](JNA_TYPE_MAPPER.md)后的主线程停点继续。Windows x64 的原版服务端 `nogui` 入口在六次独立运行中都打开了 `kernel32.dll`。下一次主线程诊断来自 `NativeLibrary.getSymbolAddress(String)`，进程首条诊断仍来自 `Cleaner$CleanerThread.run()`。六次进程均以 86 退出，服务端尚未就绪，未进入世界。

## 实际执行的路径

[来源检查](../scripts/jna-system-library-source.py)从锁定的 JNA 5.14.0 与 JNA Platform 类文件核对方法声明、调用点和库名。对照 [JNA Windows 实现](https://raw.githubusercontent.com/java-native-access/jna/5.14.0/native/dispatch.c)，[汇编实现](../native/providers/jna_system_library.asm.inc)把两个静态原生方法接入已有的模块状态与线程异常上下文。

| 原版方法 | 方法编号 | 证据范围 |
| --- | --- | --- |
| `Native.open(String,int)` | 223816 | 旧诊断 134723 已移除。原版调用了新入口，六次各打开一次系统库 |
| `Native.close(long)` | 223817 | 汇编入口通过隔离测试。原版运行中关闭次数为零 |
| `NativeLibrary$NativeLibraryDisposer.clean()` | 223932 | 原版字节码中有关闭调用，尚未接入当前程序 |

每次执行的 96 字节报告均记录一次尝试、一次成功、一次退出回收、零残留引用。传入的名字长 12 个 UTF-16 单元，匹配 `kernel32.dll`，标志为 -1。入口在线程关闭后回收剩余模块引用，单独报告回收数量。原生内存账本也分别记录 47 次分配和 47 次释放。

只接受从 24 个平台类常量核对过的模块名，按 ASCII 忽略大小写，允许表中短名或完整文件名。带扩展名的 `winspool.drv` 保留原拼写。汇编用系统目录和固定文件名组成路径，调用 [LoadLibraryExW](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexw)。-1、0、8 和 0x800 都采用受限的系统目录策略。未知名称或任意路径触发 `UnsatisfiedLinkError`，其他标志、内嵌零等不支持的输入保留运行时诊断。未实现通用第三方库加载。

每次打开独占一个引用槽，即使系统返回相同句柄。锁保护 64 个槽的预留、发布和回滚。系统装载及 [FreeLibrary](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-freelibrary) 调用在锁外执行。关闭失败时保留引用供重试。空名称引用当前进程。并发测试只覆盖引用管理，尚未测量游戏多核性能。

## 编译与验证

- 当前程序复用 93,800 个已选 Java 方法及 45,344 个类状态。重新生成了 JNA、进程入口和诊断三个目标文件，两次独立汇编结果逐字节一致。链接总数仍为 1,133 个目标文件。
- [链接检查](../scripts/jna-system-library-linked.py)核对两个适配器、模块表、导入调用和退出回收。原版方法 223891 有七处调用，223897 有一处，全部指向新的打开入口。静态检查不推断本次命中了哪一处。只读视图逐次改变一个字节，1,367 处变化均被检出，运行文件未改动。
- [原生隔离测试](../tests/jna_system_library_native.py)复用交付汇编目标文件，提供隔离的 Java 回调和模块初态。35 项检查包含重复打开、错误关闭、八线程交叉调用、满表保护和退出回收。另有 120 项编译器测试及 123 组共 1,098 项工具链测试通过。
- 诊断跟踪创建硬链接期间，一次启动前的文件身份检查检测到变化并中止。待文件稳定并重新核验后顺序复跑。仅统计完成输入核验并产出完整报告的六次独立启动，另一次诊断跟踪单独记录。

## 下一批原版代码

六次均完成系统初始化，进入原版主方法后没有正常返回。入口报告的主线程行号是 134726，进程首条诊断行号是 64467，未丢失上下文映射。另一次跟踪在 `Function` 构造方法的字节码偏移 69 观察到主线程诊断，对应调用 `NativeLibrary.getSymbolAddress`。

[批量翻译工具](../scripts/original-routed-method-batch.py)分别核验两个停点，合并直接调用、虚调用和接口实现，按原版方法编号去重。保留接收者、错误行和已有的 `Object.toString` 分派表，运行时仍按实际对象选择目标。

两个停点共得到 11 个方法，覆盖 411 字节原版代码和 207 个指令位置。自研后端已生成汇编并完成两次独立汇编比对。尚缺 11 个调用入口和 `Native.findSymbol(long,String)` 的原生实现，这批代码尚未链接或运行。客户端、Vulkan 画面、完整世界加载和启动器全流程仍待验证。
