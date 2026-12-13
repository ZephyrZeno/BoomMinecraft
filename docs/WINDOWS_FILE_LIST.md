# Windows 目录枚举（v998）

六次独立运行都越过了[上轮](STRUCTURE_ALIGNMENT.md)的 `WinNTFileSystem.list0`，首次缺失的方法均为 JNA 的 `Native$5.accept(File, String)`。服务端仍在初始化 Windows 处理器，尚未完成启动。

## 原版入口与汇编实现

[来源校验](../scripts/windows-file-list-source.py)从本地 Java 21 的 `java.base` 读取原始类，核对类摘要、访问标志、参数、调用指令和实际诊断记录。`WinNTFileSystem.list`（方法 40687）在 PC 6 经常量池第 244 项调用私有原生方法 `list0`（40688）。仅替换该方法的诊断入口 104381，保留 Java 包装方法、已选的字符串回调和原有字段映射。

[Win64 汇编实现](../native/providers/windows_file_list.asm.inc)通过已初始化的字段记录读取 `File.path`，复用现有的长路径转换。它沿用 [OpenJDK 21 的目录枚举约定](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/java.base/windows/native/libjava/WinNTFileSystem_md.c#L646-L757)，区分空目录、非目录和不存在的路径。

- 调用 [FindFirstFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-findfirstfilew) 和 [FindNextFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-findnextfilew)，读取 [WIN32_FIND_DATAW](https://learn.microsoft.com/en-us/windows/win32/api/minwinbase/ns-minwinbase-win32_find_dataw) 中的 UTF-16 文件名，跳过 `.` 和 `..`，保留普通点号前缀和枚举顺序。
- 在汇编堆中以原始 `String[]` 类型分配数组。初始容量为 16，按需翻倍并收缩到实际长度。空目录返回零长度数组，非目录和不存在的路径返回空引用。
- 搜索结束或构造字符串失败后关闭搜索句柄。数组引用依赖当前运行时只在静止点回收的约定。若引入移动式或并发回收，需要重新核查临时引用。

## 验证范围

| 验证 | 结果 |
| --- | --- |
| 开发工具 | 离线重建自研工具并核对 453 个来源文件。5 组 Rust 测试共通过 120 项 |
| 来源与回归 | 99 组 898 项通过，含 [8 项新增检查](../tests/windows_file_list_source.py) |
| [原生目录测试](../tests/windows_file_list_native.py) | 直接链接本轮目标文件、汇编堆和对象检查代码。38 项通过，包括中文、表情符号、长路径、16/17/32/65 个条目、分配失败和四线程下的 24 次查询。Java 回调和对象布局使用测试替身 |
| 实际链接 | 保留 1,100 个目标文件，替换诊断对象，新增目录枚举对象。两组独立汇编产生的 COFF 字节一致。最终 1,102 个对象，45,330 项只读反例检查通过 |
| 无账号服务端 | 同一份原生程序以 `nogui` 运行六次。系统阶段均为 `[1,1,1]`，主程序阶段均为 `[1,1,0]`，诊断行均为 64425，退出码均为 86 |

本轮没有新增 Java 方法、类状态或常驻根。镜像中的 93,563 个原始 Java 方法和 45,341 个类状态是已纳入的数量，无法据此推算启动完成百分比。上轮出现的动态类定义早停在这六次中没有复现，原因仍待查。并发目录查询只验证正确性，游戏多核性能、Vulkan 渲染、世界创建与玩家启动流程仍待验证。

## 下一处依赖

外层调用位置仍为 `WindowsHardwareAbstractionLayer.createProcessor` 的 PC 0。诊断对应 JNA 5.14.0 的 `com/sun/jna/Native$5.accept`（223876）。自研后端已将其 24 字节、12 条指令译成汇编并核对目标文件。两个字符串调用与两个字面量加载入口均可解析。该方法尚未链接进本轮服务端，需要独立验证替换诊断入口后的实际执行结果。
