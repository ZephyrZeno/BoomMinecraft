# 独占创建文件（v1001）

原版服务端已在五个独立的 JNA 临时目录里各创建一个零字节 `.dll` 文件。随后都停在 `java/io/FileOutputStream.open0(String, boolean)`，尚未写入或加载库。另一次运行在主程序开始前停在动态类定义。

## 实际执行路径

[上轮](WINDOWS_FILE_MKDIR.md)的诊断行 104377 对应 `WinNTFileSystem.createFileExclusively0(String)`。原始 Java 21 包装方法 40685 在 PC 6 经常量池项 241 调用私有原生方法 40686。[生成工具](../scripts/windows-file-list-source.py)核对两个方法、原始类摘要、操作号和 `IOException(String)` 构造方法。目录枚举、创建目录和独占创建文件分别绑定到三个入口，使用相同的字符串布局与路径转换。

[汇编文件服务](../native/providers/windows_file_exclusive.asm.inc)按照 [OpenJDK 21 的文件创建逻辑](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/java.base/windows/native/libjava/WinNTFileSystem_md.c#L613-L655)，直接读取原始字符串路径，并在创建前检查保留设备名。

- 用 [CreateFileW 的 CREATE_NEW 模式](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)请求创建。已有文件或目录时返回假，创建成功后关闭句柄。
- 对其他失败，保留创建调用的错误码，再检查目标是否已经存在。若需要抛异常，用 [FormatMessageW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-formatmessagew)取得消息，按 [JDK 的处理规则](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/java.base/windows/native/libjava/jni_util_md.c)清理结尾，调用已选入的原始异常构造方法，再由汇编运行时传播异常。

## 验证与未完成项

| 检查 | 结果 |
| --- | --- |
| [Win64 原生测试](../tests/windows_file_list_native.py) | 63 项通过。新增 11 项包括同名文件内容保护、中文与长路径、缺少父目录、分配失败及四线程竞争。使用真实汇编堆、类型检查和异常传播，Java 构造方法及类布局使用测试替身 |
| [来源检查](../tests/windows_file_exclusive_source.py)与回归 | 103 组共 924 项通过。另有五组 Rust 编译工具测试共 120 项通过 |
| 镜像 | 复用 1,101 个对象，替换目录服务及诊断对象。复核三个入口、原版方法表、分派表和启动参数，46,026 项只读反例全部被拒绝 |
| 五次进入主程序 | 系统阶段 `[1,1,1]`、主程序 `[1,1,0]`。首个诊断行 100757，方法 39451，退出码 86 |
| 一次早停 | 主程序 `[0,0,0]`，诊断行 0，退出码 70。上下文为 `MethodHandles$Lookup$ClassDefiner.defineClass` 的 PC 57，原因仍未确定 |

现有[标准输出汇编服务](../native/providers/file_output_standard.asm.inc)只处理标准输出和标准错误。下一步需要接入普通文件的打开、写入、关闭和异常路径，并核验实际输出。完整服务端启动、世界创建、客户端、Vulkan 和游戏多核性能仍待验证。
