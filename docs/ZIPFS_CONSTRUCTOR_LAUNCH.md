# 原生服务端创建 ZIP 文件系统提供程序实例

三次无账号启动均进入了原版服务端 `Main`，越过了[上次的构造方法入口](ZIPFS_PROVIDER_LAUNCH.md)。JDK 开始向 ZIP 文件系统提供程序查询它支持的 URI 方案。当前可执行文件在 `ZipFileSystemProvider.getScheme()` 处触发诊断，退出码为 86。服务端仍未就绪，尚未验证世界和客户端。

## 构造方法如何接入

[服务提供程序构建工具](../scripts/runtime-module-service-batch.py)重新读取模块声明和类文件，把所选提供程序与反射调用表里的构造方法对应起来。它会检查类、声明位置、访问标志、参数和方法体摘要，再由[构造方法链接检查器](../scripts/original-constructor-family-linked.py)核对可执行文件内的地址。

本次接入 `ZipFileSystemProvider.<init>()V`，撤销对应的诊断入口，保留原有的 `FileSystemProvider()` 和 `HashMap()` 两个调用目标。更新了反射调用表和栈帧记录，选入编译的原始 Java 方法从 95,279 个增加到 95,280 个。这个数字包括 JDK 和依赖库，不能用来估算游戏完成率。

| 检查 | 结果 |
| --- | --- |
| 汇编与链接 | 4 个单元各汇编两次，替换 3 个对象，新增 1 个，保留 1,425 个 |
| 栈深检查 | 新增 1 处，共 115,558 处 |
| 入口 | 链接器报告 `LNK4216`，导出的 `boom_process_entry` 与可执行文件入口一致 |
| 三次进程退出 | 每次跟踪到的 1,401 次原生内存分配均已释放，停止时监视器计数为 0 |
| 自动测试 | 51 项专项检查和 3,144 项回归测试通过，包含[新增的 6 项校验](../tests/runtime_module_service_batch.py)，两组有重叠 |

## 下一个方法

三次运行的主线程和进程记录均指向诊断行 55,528。原始指令位于 `FileSystemProvider.loadInstalledProviders()` 的位置 42，是一次虚调用。结合诊断行可以确定实际缺失的是 ZIP 提供程序实现的 `getScheme()`。

[自动翻译器](../scripts/original-entry-auto-batch.py)已选出该方法。原始字节码包含加载字符串和返回引用两条指令。两次独立汇编生成的目标文件一致，6 个外部符号都已有实现。还需将它接入可执行文件并复测，才能确认该调用返回。
