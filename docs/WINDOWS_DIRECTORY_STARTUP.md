# 原版 Windows 目录枚举接入验证

四个原版 Windows NIO 目录 native 已接入自研汇编实现。实际原版 Main 已执行目录枚举，返回有效的原版 `FirstFile` 和 `String`，并完成搜索句柄关闭；启动停点推进到 `ByteArrayAccess.i2bBig4` 中尚未接入的 `VarHandle.set` 调用。

**完整原版游戏、世界创建、Vulkan 游戏画面、游戏内多核/GPU/内存优化，以及完整 SHA、DRBG 结果验证仍未完成。** 本轮目录调用和独立并发测试不代表这些目标已完成。

## 汇编实现与生命周期

依据锁定的 OpenJDK 21.0.13+3 [WindowsNativeDispatcher.c](https://github.com/openjdk/jdk21u/blob/jdk-21.0.13%2B3/src/java.base/windows/native/libnio/fs/WindowsNativeDispatcher.c)，从原版 Class、声明、继承字段布局和已选择的构造器重放来源。游戏执行部分全部使用汇编；C 探针仅在构建期读取当前 Windows SDK 的结构和错误常量。

| 原版方法 | UID | 实现 |
| --- | --- | --- |
| `FindFirstFile0(long,FirstFile)` | 138183 | 调用 FindFirstFileW，构造原版 String，按来源布局写入 handle/name/attributes |
| `FindFirstFile1(long,long)` | 138185 | 在借用的原生缓冲区中写入完整查找数据，返回真实搜索句柄 |
| `FindNextFile0(long,long)` | 138187 | 调用 FindNextFileW，返回原版 String；ERROR_NO_MORE_FILES 正常返回 null |
| `FindClose(long)` | 138192 | 关闭本组件登记的搜索句柄；失败保留状态，构造原版 WindowsException |

系统 API 的失败与终止条件分别按 [FindFirstFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-findfirstfilew)、[FindNextFileW](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-findnextfilew) 和 [FindClose](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-findclose) 处理。只把 INVALID_HANDLE_VALUE 当作打开失败，零值句柄有独立测试。错误通过原版 `WindowsException(int)` 构造器和汇编异常发布流程传播。

路径与输出内存通过已有 Owner/Span 汇编借用，限定在逻辑分配范围内，输出至少 592 字节。路径扫描不越过逻辑尾部；双缓冲区按地址顺序取得租约，并检查分配代际，拒绝同一分配的输入输出别名。系统调用后先释放缓冲区租约和句柄锁，再构造 Java 字符串。

组件有 4096 个句柄记录和 256 个持久调用槽。句柄采用代际检查和独立 SRW 锁，不同句柄可独立进入系统调用。缓冲区释放失败时保留调用槽和租约；关闭失败时保留句柄，静止排空阶段重试。没有丢弃失败所有权或把失败记作成功。

256 个临时 OOP 根通过实际 Entry 注册：全部根跨度 90→91，选定组件跨度 80→81、单元 54167→54423。静态 UFST 根 72930 不变。Entry 的变更仅增加根注册、目录排空和报告钩子，完整可逆投影保留原有 Main 调用和其他过程。

堆仍为 explicit/quiescent 非移动模型，native 中间 OOP 不支持并发 GC；没有增加自动 GC、分配重试或安全点。

## 原版入口暴露的旧 ABI 问题

初次接入时，真实入口在目录调用前产生 kind20。只读观察确认 Context+16 没有待处理异常，但 Context+24 含有效的执行元数据。旧 initIDs 把 +24 当作异常字段而提前返回，未完成目录字段缓存初始化。

本轮对目录初始化、文件属性查询、WindowsException 辅助构造三个完整旧内核做可逆投影，把十处旧 +24 零值判断改为 +16 pending 判断；保留不透明的 +24，其他源码、字段行和过程不变。旧内核文件与历史回执保留原范围。另有 36 项实际 COFF 入口检查和 9 项来源拒绝检查，验证非零元数据、已有错误及 pending 的保留；这些入口测试使用未到达的受控 Java/元数据同伴，不冒充原版初始化成功。

## 验证范围

目录独立测试通过 **20 组**检查和 **10 项**来源拒绝检查，其中真实 Windows 3 组、受控系统路径 17 组。

- 真实隔离目录包含 ASCII、中文、补充平面字符和子目录；验证字段、UTF-16、完整原生输出、后续枚举、正常结束、真实缺失路径及进程句柄数平衡。
- 覆盖未知/零值句柄、打开/枚举/关闭错误、关闭重试、字符串失败回滚、异常构造失败、591 字节短缓冲区、同分配别名和无终止符路径。
- 两个不同句柄可同时进入受控系统调用；这项并发能力检查不等于 Minecraft 游戏多核优化。
- 注入受控租约令牌错误，确认释放失败时槽位和所有权保留；恢复后排空释放租约，关闭失败仍保留句柄，下一次排空完成回收。

测试链接未修改的生产目录对象及真实 Owner/Span/汇编堆；Java Class/String/Throwable/构造器采用受控同伴。因此独立测试不记作原版 Java 执行，实际原版返回另行观察。

实际图为 **568 个对象、288 个元数据所有者**：新增 1 个、替换 5 个、保留 562 个。六个变更对象完成实际/规范汇编完整 COFF 比较；当前 PE 完整核对六个变更对象和十八个保留对象，共 **24 个**。其余对象核对被引用目标，未宣称所有链接对象都重新完成全段验证。

旧属性组件有一个未引用的 8 字节只读常量。为定位它，使用相同对象和选项进行 /BREPRO 链接并输出映射，要求重链接 PE 与当前 PE 的全部字节一致，随后将映射仅作为候选位置，仍执行完整 COFF 字节、重定位、初始数据和展开信息检查。没有放宽成熟 PE 校验器。当前 WinSock 序号导入和八项拒绝检查通过。

没有新增原版 Java Code、Class、命名空间 ID 或可见栈帧；四个 native 声明从显式诊断接入实现。可见原版帧 90709、Trace 元数据 518979、静态字段行 50481 均不变，这些数字不是执行覆盖率。

## 实际原版返回与下一停点

真实原版入口自然退出 86，没有超时；严格报告检查通过。Main 初始化/调用/返回标记 `1/1/0`，清理标记 7，原生错误码 0，持有监视器归零。

本次实际运行记录 **1029 次已开始并完成的目录调用**，搜索句柄打开和关闭各 **1 次**；结束时活跃调用、存活句柄、待回收调用、临时根和缓冲区令牌均为零。

硬件返回观察确认 UID 138183 返回有效原版 FirstFile、非空原版 String 和已登记的真实搜索句柄；Context 无错误、无 pending，+24 元数据保留，调用槽已退役且临时根清零。观察只修改硬件调试寄存器，没有修改机器码、Java 对象、Context 或返回值。没有另行声称原版 Main 执行了 FindFirstFile1。

| 新边界 | 结果 |
| --- | --- |
| 原版方法 | Class 15379，`sun/security/provider/ByteArrayAccess.i2bBig4(I[BI)V`，UID 141193 |
| 原版调用 | PC 6，CP 13，invokevirtual；`java/lang/invoke/VarHandle.set([BII)V` |
| 实际诊断 | 行 138326、类别 3、`boom_batch_call_15379_13_182` |
| 首次 Context | kind45057，UID 141193，PC 6，深度 20，pending 0 |
| 最终父层 Context | UID 141165，PC 87；同一诊断行 |

下一步补齐有来源记录的 byte[] VarHandle 写入路径并继续后续依赖。仍不能把到达这一步记为完整 SHA、DRBG 随机输出、游戏启动、世界创建或 Vulkan 渲染完成。

## 本机回执

输入、生成物和回执位于忽略目录 `.boom/windows-directory-v800-a`。辅助进程均无窗口运行；未读取账号或令牌、未创建世界，未使用 Computer Use 或 JVM/GraalVM 回退。

核对引用后删除本轮六个链接 `.lib/.exp` 副产物（66234438 字节），并将已逐字节核对一致的复现镜像替换为硬链接（851101184 字节），保留相同路径、内容、映射和回执。此前两组被自动审批拒绝的删除目标未重试。源码、原版输入、当前运行图和必要验证产物均保留。

| 回执 | SHA-256 |
| --- | --- |
| `source-d/verification.json` | `8c021dba94af94a7dff879918b5b43617c24e66891502503c6d7f152be28976d` |
| `machine-d/verification.json` | `b0c0fe574ac5658d26d1b11ebb384eb676a180b689074a13100fbfbc53c4c70e` |
| `ABI-a/verification.json` | `81f1c1c96439435e916968142a6d18fe092d1f858f0003b1a71e57c00c7b3e11` |
| `native-tests-a/verification.json` | `786eae814b520eb14023d07a5eb85047a64107be46bc8b51bae9e7081071fd13` |
| `nio-context-tests-b/verification.json` | `fa93a6edae6258a2aba924b8e1870d2880528b2753b10d5bcd91900cbd9a70cf` |
| `link-map-a/verification.json` | `d88d85a0a91c7784d3e53066685cf9c85b16c9d42384e63524a209e0510f147b` |
| `ordinal-import-tests-b/verification.json` | `17ba48f3cf4aa9eefa0ceb8e414dce46858a4a83e07ddebeeb9d9643b23f5c33` |
| `PE-b/verification.json` | `f6eb60104386e3397b2eb57969e70791fd826977835dd8606813d82ca9c7d24e` |
| `run-b/strict-reports.json` | `06d61196b6a017673750f4580dcb474d053cabf67117265e32410a1ad47e9656` |
| `first-return-c/verification.json` | `61148370ed01cd86c71eeb05e23501bb95265390c3a89d3f7cd8091b11ddf7a9` |
| `next-source-stop-a.json` | `a4b1cb0197e097608384944d7674b2b9851238ce39b738e43c077a0ec33df367` |

前一轮：[原版网卡属性](NETWORK_INTERFACE_PROPERTIES_STARTUP.md)。
