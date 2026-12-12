# Windows 目录创建与服务端入口（v963）

**6 次免登录启动中有 5 次在各自的隔离目录内创建了 `logs`。** 另一次在更早的动态类定义阶段停止。
6 次都完成了 `System` 三个阶段和 17 组既有代理类初始化，均未完成服务端 `Main` 的静态初始化，
没有调用 `main(String[])`。进程自然退出，退出码 70，清理标志 7，原生错误码 0。世界和客户端尚未验证。

## 原版调用与汇编实现

[来源检查](../scripts/windows-create-directory-source.py) 读取已选定的 Java 21 类文件，核对原始声明、
已编译的 Java 包装方法和 JDK 本地实现的版本。v962 的主线程位置是 `CreateDirectory` 的 PC 11，
对应 `NativeBuffer.address()`。实际原生调用在 PC 15，引用常量池第 48 项 `CreateDirectory0(JJ)V`。
原入口的诊断行 52962 指向该方法的 UID 138176。

[Windows x64 汇编服务](../native/providers/windows_nio_create_directory.asm.inc) 在持有原生缓冲区读权限期间
检查 UTF-16 结束符并调用 `CreateDirectoryW`。失败时立即保存 Windows 错误码，释放缓冲区后再交给原有的
`WindowsException` 构造和抛出逻辑。服务复用已有的 256 个并发槽位和异常根。当前仅支持默认安全描述符。
显式指定描述符时返回未支持状态，调用不会创建目录。

原版映像仍为 998 个链接对象。替换了 NIO 服务对象和原诊断对象，其余 996 个对象保留。
新调用使用原有类型与方法编号，没有增加持久根。两份独立汇编的对象已比对，并在链接结果中核对了原方法入口、
栈帧记录、槽位和异常根、调用目标以及 Windows 导入。

## 实际停止位置

| 正常进程 | 退出时记录的位置 | 观察结果 |
| --- | --- | --- |
| 5 次 | `Blocker.currentCarrierThread`，UID 112599，PC 3 | `Species_LI` 已初始化，创建了 `logs` |
| 1 次 | `Lookup$ClassDefiner.defineClass`，UID 47313，PC 57 | `Species_LI` 尚未提交，未创建 `logs` |

主线程位置记录了最近的 Java 调用，不能只靠这一位置判断哪个原生服务拒绝了请求。
另行链接的两个诊断程序分别检查了以下情况。

- 两次文件诊断都在 [RAF 打开逻辑](../native/providers/raf_io_shared.asm.inc) 拒绝请求时记录到
  `O_RDWR = 2`、UID 112599 和 PC 3。该分支只接受 `O_RDONLY = 1`。
  [已有文件服务](RANDOM_ACCESS_FILE_IO.md) 仍需支持读写打开和后续写入。
- 四次类定义诊断中有一次捕获了 1279 字节的 `LambdaForm$MH`。这份输入与现有 90 个模板都不同，
  已通过数组展开的原始字节码检查，尚未编入程序。正常进程没有采集类字节，无法据此认定请求完全相同。

## 验证范围

- [原生测试](../tests/windows_create_directory_native.py) 直接调用配对汇编的原生入口、真实的内存所有者和
  Windows 目录 API。16 项检查通过，含非 ASCII 路径、重复创建、父目录缺失、越界保护和已有异常。
  8 个请求并发创建同一路径，1 个成功，7 个返回错误 183。测试只在 Java 异常构造前记录错误码。
- [来源检查用例](../tests/windows_create_directory_source.py) 与相关回归共 375 项通过。
  新增的汇编已计入 450 份编译器输入，离线重建了两个开发工具并通过五组 Rust 测试。
- 上述并发测试验证了目录服务的行为。游戏内多核、GPU 和内存性能仍需在能运行完整游戏后测量。
