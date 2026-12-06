# 构造器调用表同步与实际停点

本轮修复构造器调用表与当前翻译选集不同步的问题。实际原版入口从类型化分派器的内部错误，转为明确报告缺失的原版 `DRBG` 构造器。**该构造器尚未翻译执行，完整游戏、世界、汇编 Vulkan 和游戏内多核/GPU/内存优化仍未完成。**

前一轮的隐藏类接入、初始化观察和验证范围见[引用组合 LambdaForm 的原版入口接入](REFERENCE_COMPOSITION_STARTUP.md)。

## 问题与修改

构造器调用目录保留着较早的类与方法选集。原版 `sun/security/provider/DRBG` 的类状态后来已接入，但目录仍指向“类待初始化”回调；回调完成后，类型化分派器仍无法调用尚未翻译的构造器，最后报告内部错误。

`scripts/original-constructor-selection-source.py` 按当前选集重建原版目录前缀，依次区分类未接入、方法未接入和构造器可调用三种状态。它核对声明与 Code 摘要，保留既有禁用项、生成类目录和全部旧过程源码，并提供完整源码逆向还原检查。

- 检查 67,407 个原版构造器目录项，更新 43,959 项。
- 为已经存在于 Java 方法选集的构造器补充 1,484 条 CINV 调用记录；这些记录不是新翻译的 Java 方法，也不表示已经在实际入口执行。
- 保留 5 个显式禁用项，以及先前接入的 11,594 条原版可调用记录。

重生成暴露了 42,475 个尚无实际符号所有者的原版构造器引用。`scripts/original-constructor-pending-source.py` 和汇编诊断组件 `native/diagnostic/unselected_constructor.asm.inc` 为它们提供明确的未翻译停点：Context 种类为 20，PC 为 0，UID 来自原始声明。既有错误、待抛引用、调用深度和 VM-plan 字段保持原状。

这些入口不会执行 Java 构造器、分配对象或返回成功结果。原版 Java 方法与类状态选集没有增加，也没有用诊断入口冒充游戏逻辑实现。

## 验证范围

- 来源测试覆盖三种就绪状态及“只有方法、没有类状态”的情况，并检查禁用与不可用记录；拒绝 14 种声明、摘要、目录、参数或还原数据损坏。
- 诊断生成拒绝 7 种来源或所有权错误。受控原生 DLL 调用全部 42,475 个入口，检查每个 UID；另有 15 个空 Context、既有错误和待抛引用保护用例。这些测试不执行原版 Java。
- 修改后的目录对象两次汇编结果一致，旧 Java 与初始化指令的字节和权限保持原状。新增诊断对象也通过成对完整 COFF 比较。
- 最终映像含 545 个对象：替换 1 个、新增 1 个、保留 543 个，当前源码所有者为 263 个。类型、字段、根、原版可见栈帧和 Trace 元数据容量保持前一轮数值。
- 对最终 EXE 完整物化 2 个改动对象与 9 个相关保留对象，检查具名重定位闭包、BSS、节权限及异常展开。没有宣称全部 545 个对象都重新物化。
- 未调试的隔离入口自然退出，退出码为 70，没有超时；Main 标记为 `1/1/0`，资源清理标志为 7，原生错误和残留监视器计数为零。

只读硬件观察确认首次停点为：

| 字段 | 实际结果 |
| --- | --- |
| 原版目标 | `sun/security/provider/DRBG.<init>(SecureRandomParameters)V` |
| 类 / UID / PC | 15387 / 141243 / 0 |
| Context 种类 / 待抛引用 | 20 / 0 |
| 原始 Code 长度 | 849 字节，尚未进入 Java 方法选集 |
| 当前回调 | `boom_m141243`，明确的未翻译诊断 |

当前调用表、诊断过程和实际写入 Context 的指令均由当前 COFF 与 EXE 绑定。观察只修改调试寄存器，没有写入 Context、Java 数据或游戏代码；没有证明构造器 Java Code 已执行，也没有构造可捕获的 Java 异常。

## 后续工作与回执

下一步需要让自研后端选择并生成该构造器的原版 Code，补齐其真实调用、常量、分派、初始化和异常处理依赖，再重跑同一入口。调用表同步与诊断修复本身不能换算为完整游戏进度。

本地回执位于忽略目录 `.boom/constructor-selection-v787-a/`，原版输入与生成物不提交到 Git：

- `source-a/verification.json`、`source-tests-a/verification.json`：目录重建与来源测试。
- `machine-a/verification.json`：目录对象及旧指令保护。
- `pending-owner-inventory-a.json`、`pending-source-a/verification.json`：实际符号所有权与原版缺失构造器。
- `pending-machine-a/verification.json`、`pending-native-tests-a/verification.json`：诊断汇编及受控原生测试。
- `image-b/verification.json`、`PE-a/verification.json`：最终实际映像与物化范围。
- `run-a/strict-reports.json`、`frontier-b/verification.json`、`next-source-stop-a.json`：实际入口、清理状态与首次停点。

无引用产物的清理仍受自动审批拦截，相关文件保留，未计入已释放空间。
