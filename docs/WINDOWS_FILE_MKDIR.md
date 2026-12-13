# Windows 创建目录（v1000）

六次独立的 `nogui` 运行都在各自的临时目录中创建了一个 JNA 子目录。原版服务端仍停在 Windows 处理器初始化，下一处缺失方法是 `WinNTFileSystem.createFileExclusively0(String)`。

## 调用与路径

[上轮](JNA_FILE_FILTER.md)的诊断行 104391 来自 Java 21 原始类 `java/io/WinNTFileSystem`。方法 40689 `createDirectory` 在 PC 6 通过常量池项 248 调用私有实例原生方法 40690 `createDirectory0(File)`。原始 Java 代码继续负责 `Blocker.begin`、`Blocker.end`、无效路径检查和递归创建父目录的逻辑。

[来源检查与适配器生成](../scripts/windows-file-list-source.py)要求目录创建和枚举使用同一个原始类、相同的字段映射和字符串布局。两者各有独立的方法入口、操作号与栈帧。只生成目录枚举时，不声明创建目录的外部调用。

[Win64 汇编](../native/providers/windows_file_list.asm.inc)从原始 `File` 对象取得 UTF-16 路径，复用已有的长路径转换和缓冲区释放流程。依据 [OpenJDK 21 的 Windows 实现](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/java.base/windows/native/libjava/WinNTFileSystem_md.c#L807-L825)，每次只调用一次 [CreateDirectoryW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createdirectoryw)。创建成功返回真，目录已存在或父目录缺失返回假。直接调用原生入口时，包含空字符的路径也不会按前缀创建目录。

## 实测

- [原生测试](../tests/windows_file_list_native.py)用实际链接的目标文件、汇编堆和 Win32 文件系统完成 52 项检查。保留 38 项目录枚举检查，新增 14 项创建及交叉检查。四个工作线程同时创建同一目录，只有一个得到真，随后重新枚举能看到新目录。对象布局与 Java 回调使用测试替身。
- 离线重建编译工具，五组 Rust 测试共通过 120 项。102 组回归共通过 919 项，含[创建目录的来源检查](../tests/windows_file_create_source.py)。
- 实际镜像保留 1,101 个目标文件，替换目录服务和剩余诊断两个对象，总数仍为 1,103。复核两种原生入口、六张分派表和十个方法目录入口，46,026 项只读反例检查通过。
- 六个独立原生进程均到达系统阶段 `[1,1,1]`、主程序阶段 `[1,1,0]`。各自的运行目录均出现一个真实的 JNA 子目录，未跟随目录链接。六次首个诊断均为 104377，方法号 40686，进程退出码 86。

当前没有完整的服务端启动、世界创建或客户端渲染结果。此前偶发的动态类定义早停在这六次中未出现。并发目录创建只验证文件系统语义，无法作为游戏多核性能验收依据。
