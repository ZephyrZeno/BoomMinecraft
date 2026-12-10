# 启动前自动准备原版 JDK 时区资源

当前开发入口在创建汇编进程之前，自动核对并准备原版 `lib/tzdb.dat` 与 `lib/tzmappings`。资源缺失错误已在真实 738 对象汇编镜像中消除；程序随后进入此前未覆盖的 CRC32 路径，停在尚未实现的原生方法。**完整原版启动、客户端和世界均未完成。**

后续[原版 CRC32 汇编实现](CRC32_NATIVE.md)已接入新的 739 对象开发镜像；下述 CRC32 停点属于本资源准备阶段的历史记录，最新实际缺口见后续文档。

## 来源与启动顺序

正式工具为 `scripts/stage-jdk-runtime-resources.py`。它从明确接受的构建及 main-owner 验证回执出发，核对对象唯一归属、原版系统类目录、JDK modules 摘要，以及冻结属性 ZIP 中的 `java.home`。资源仅从该 modules 所在的同一原版 JDK 目录取得，发布到本项目隔离的既定 `java.home`。

两个资源的摘要是在本轮从同一 JDK 目录读取并于复制前后校验的；它们并非此前输入锁已记录的资源摘要。回执明确记录这一范围，不把新的来源采集说成旧锁已覆盖。

`scripts/launch-assembly-entry.py` 将资源准备接入开发启动命令：

1. 校验实际构建、PE 和原生 EXE／DLL 绑定，完成资源只读预检。
2. 自动准备两个资源，发布独立来源回执，再创建隐藏窗口的汇编进程。
3. 将输出写入新的隔离运行目录，记录自然退出或仅终止本命令持有的超时子进程。
4. 复核全部输入对象、EXE、DLL 和资源摘要，保存原始二进制报告。

已有且字节一致的目标直接复用；已有不同内容则在启动前失败。新文件先完成同目录临时写入、摘要核对和 flush，再以排他硬链接原子发布，不覆盖已有文件。并发发布及中途失败留下的完整文件在下一次启动重新核验，临时文件仅在所有权一致时删除。

该命令明确要求 `--development-prefix`，保留 `full_game_ready=false`。当前玩家入口 `src/startup.rs::play_with_root` 仍未完成游戏链接与执行；开发命令并不表示玩家启动器已经可用。玩家界面继续只提供启动流程，无单独翻译或编译按钮。

## 验证结果与实际停点

- 31 项资源测试使用隔离的真实文件及命令行夹具，覆盖来源绑定、目标冲突、并发发布、输入变化、失败恢复和临时文件所有权。8 项启动测试使用模拟子进程，验证资源准备顺序、隐藏窗口、超时和失败清理；这些测试本身不算游戏执行证据。
- 独立真实运行使用已发布 860 阶段的同一 738 对象镜像。首次自动创建两个资源，后续复跑复用正确文件；全部对象、EXE、DLL 和资源在运行前后摘要一致。
- 最新真实运行自然退出码为 86，System 阶段为 `111`，Main 为 `000`，cleanup 为 7、native error 为 0，标准错误为空。原先的 `tzdb.dat` FileNotFoundException 和日期转换器错误均未出现。
- 最新九份代理报告的 clinit 状态为 `[2,2,2,0,0,0,0,0,0]`。此前九个代理全部初始化的结果属于资源未准备时的历史运行；不能把该旧结果当成这次执行仍已走过所有代理。
- 首次诊断行 131173，主 Context 为 kind `0xB001`、UID 75352、PC 5。它对应原版 `Checksum.update([B)V` 的接口调用；当前分派已经选择 `CRC32.update([BII)V`，继而经原版包装方法调用 `CRC32.updateBytes0(I[BII)I`，UID 75327。
- 原版声明是 Class 7688 中的 `private static native int updateBytes0(int, byte[], int, int)`，无 Java Code。当前唯一链接的诊断组件仍将 `boom_m75327` 转入明确停止入口。下一步应来源绑定地实现该汇编 native，并仅退休对应诊断；无需重写已选择的 Checksum 分派。

资源准备没有修改 Java Code、游戏运行时或对象图。完整原版、退出资源 drain、客户端、汇编 Vulkan 和游戏内多核／GPU／内存优化仍待完成。此前捕获的 `Documented` 代理已单独完成来源及 Code 准备，尚未安装，暂列为后续候选。

## 本机回执

本轮回执位于忽略目录 `.boom/jdk-runtime-resources-v861-a/`：

- `formal-tests-b.json`、`launch-tests-d-run.*`：31 项资源测试和 8 项模拟子进程测试。
- `launch-a/resources/receipt.json`：首次创建两个真实资源的记录。
- `launch-c/execution.json`、`launch-c/resources/receipt.json`、`native-observation-c.json`：当前正式工具对应的真实执行、复用及报告解码。
- `error-source/latest-c-first-stop-a.json`：原版声明、诊断绑定和最新真实停点。
- `final-verification-a.json`：正式工具、独立测试、真实运行和首次 native 缺口的统一核验。

较早的 launch-a／launch-b 执行记录绑定当时版本的启动辅助工具，按历史版本保留；当前执行证据使用 launch-c。磁盘清理及保留依赖复核见[存储维护](STORAGE_MAINTENANCE.md)。
