# Windows 文件删除与 JNA 初始化依赖（v1004）

六次独立的无账号 `nogui` 服务端启动均越过了[上轮的临时库清理位置](JNA_DISPATCH.md)。每次都在新的隔离目录留下原始临时库和同名的空 `.dll.x` 标记，随后在 `com.sun.jna.Native.initIDs()` 停止。原版服务端尚未完成初始化。

## 文件删除

[构建脚本](../scripts/windows-file-list-source.py)从 Java 21 的原始类核对 `WinNTFileSystem.delete(File)`。方法 40695 在 PC 6 通过常量池项 259 调用私有实例方法 `delete0(File)`，其方法编号为 40696。只有这个未实现的诊断入口被替换。

[汇编实现](../native/providers/windows_file_list.asm.inc)与列目录、建目录和独占创建共用已校验的 `File.path` 字段和 Windows 长路径转换。路径包含空字符时拒绝操作，避免截断后误删。按照 [OpenJDK 21 的删除逻辑](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/java.base/windows/native/libjava/WinNTFileSystem_md.c#L615-L644)，先尝试恢复普通属性，再查询目标类型。文件调用 [DeleteFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-deletefilew)，目录调用 [RemoveDirectoryW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-removedirectoryw)。操作只针对一个路径，不遍历子目录。

实际启动时，临时库仍由汇编加载模块持有，未共享删除权限。[原版 JNA 的清理逻辑](https://github.com/java-native-access/jna/blob/5.14.0/src/com/sun/jna/Native.java)在删除失败时创建延后清理的标记。六个库均与锁定包中的 254,464 字节资源逐字节一致，文件名和对应空标记逐一匹配。

## 批量翻译下一处依赖

新诊断行 134718 对应 `Native.initIDs`，编号 223716。原版类初始化器在 PC 404 通过常量池项 500 调用它，紧接着第六项 ABI 大小写入。[依赖提取工具](../scripts/jna-init-ids-source.py)核对 [JNA 5.14.0 初始化源码](https://github.com/java-native-access/jna/blob/5.14.0/native/dispatch.c#L2862-L3040)、原包类文件和当前映像的方法选择记录。

- 涉及 15 个类、19 个方法、5 个实例字段和 13 个静态类型指针字段。方法中有 3 个抽象声明，另有 1 个构造方法已入选。
- 未入选的 15 个具体方法，加上 `CallbackReference$AttachOptions` 和 `JNIEnv` 两个类的初始化器，共形成 17 个翻译起点。[多起点遍历](../scripts/original-entry-call-batch.py)按原始方法编号去重，共收集 73 个方法，记录 369 个调用位置。
- 自研后端为 73 个方法生成了汇编，覆盖 4,141 字节原始代码和 2,031 个字节码位置。每个方法两次独立汇编得到的 COFF 对象均逐字节一致。这批对象尚未链接或执行。
- 对照当前映像，尚缺 95 个导入符号，其中有 45 个虚调用、39 个接口调用、3 个类状态、5 个静态字段和 3 个方法。后续还要实现加载时的 ID 登记和类型指针初始化，保留真实分派和异常行为。

## 验证

| 范围 | 结果 |
| --- | --- |
| 服务端映像 | 1,103 个链接对象中替换了 2 个。重新核对 4 个 Windows 文件操作、JNA 加载及 ABI 入口、810,023 个待核对地址和 183 个根区间 |
| [原生文件测试](../tests/windows_file_list_native.py) | 77 项通过。覆盖占用后释放、只读文件、长路径、非空目录、空目录、相邻文件保留和并发删除。测试使用实际汇编对象与 Windows 文件，Java 回调由测试提供 |
| 回归 | 107 组共 949 项源码测试、120 项 Rust 测试和 46,026 项只读映像反例检查通过 |
| 实际启动 | 6 个进程均自行退出，退出码为 86。System 阶段为 `[1,1,1]`，Main 阶段为 `[1,1,0]`。无账号文件访问，无 JVM 回退 |

临时库、编译对象和运行回执只保留在本地。客户端、世界创建、汇编 Vulkan 渲染和完整启动器流程仍未完成。
