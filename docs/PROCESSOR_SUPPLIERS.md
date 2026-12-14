# 处理器查询函数与 Windows 处理器计数（v1038）

6 次无账号 `nogui` 实跑均进入原版 1.21.1 服务端 `Main`。相较[上一轮](JNA_NATIVE_MAPPED.md)，同一构造器从字节码偏移 6 推进到 118。当前还不能开服、加载世界或启动客户端。

## 已在服务端验证

- `AbstractCentralProcessor.<init>()` 已越过偏移 6、19、35、55、71、87、103 的 7 处 `invokedynamic`。逐一核对了原始字节码和可执行文件中的 x64 调用目标。这里创建了查询函数，尚未验证它们的 `Supplier.get()` 都已被调用，也没有测得游戏多核加速。
- 6 次首次诊断与主线程记录均为 138732，退出码均为 86，退出清理通过。偏移 118 的 `invokevirtual` 对应常量池项 56。Windows 接收对象的分派表指向 `WindowsCentralProcessor.initProcessorCounts()`，其 143 字节方法体尚未接入当前程序。
- 本次接入 7 个生成类、21 个生成方法和 167 个来自原始类文件的 Java 方法。当前程序由 1,188 个目标文件链接而成，选入 94,200 个 Java 方法，包含 JDK 和依赖库。这个数不代表执行覆盖率或游戏完成度。

## 构建与下一批依赖

[分派表生成器](../scripts/normal-lambda-bound-supplier-tables.py)在扩展已有表前核对原始方法和行顺序。修复了[保护域生成器](../scripts/normal-protection-domains-assembly.py)对 JSON 缩进的依赖，恢复紧凑格式下遗漏的两个运行时映像提供方。145 组共 1,413 项测试通过。

[接口依赖分析](../scripts/original-retained-interface-batch.py)将当前方法所需的接口表和实现目标单独列出，保留原有接收方和错误行。下一批 33 个方法含 2,072 字节原始代码，已分别汇编两次并核对目标代码、符号和重定位。尚缺 43 个链接符号，这批方法没有进入上述 6 次运行。

已核对 51 处接口调用，其中 16 处需要适配。两张新接口表已从 Windows 代理类找到 `GetLogicalProcessorInformation` 和 `GetLogicalProcessorInformationEx` 的目标，仍需接入并实跑验证。
