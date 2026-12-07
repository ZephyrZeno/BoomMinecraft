# DRBG 算法选择原版方法接入

实际原生入口已越过 `AbstractDrbg.configure` 的 PC 332 算法选择停点，进入 `SecureRandom.nextBytes([B)V`。**完整游戏启动、世界、汇编 Vulkan 及游戏内多核/GPU/内存优化仍未完成。**

前一基线见[熵源工厂与整型参数接入](DRBG_ENTROPY_SOURCE_STARTUP.md)。本轮批量接入哈希与 CTR 两个算法选择入口及其原始依赖，没有使用 JVM/GraalVM 回退。

## 原版代码批次

自研后端按原始 Class、Code、缓存 IR 和汇编重放五个方法，共十个完整函数：

| 所属类 | 原版方法 | UID |
| --- | --- | ---: |
| `AbstractDrbg` | `getStandardStrength(I)I` | 141171 |
| `AbstractHashDrbg` | `alg2strength(String)I` | 141182 |
| `AbstractHashDrbg` | `chooseAlgorithmAndStrength()V` | 141183 |
| `CtrDrbg` | `alg2strength(String)I` | 141230 |
| `CtrDrbg` | `chooseAlgorithmAndStrength()V` | 141231 |

选集没有增加类状态、构造器、类初始化器、静态字段、分派表、常量、异常表、数组克隆数据或 native 实现。因此，本轮保留当前运行时与元数据，只加入方法代码、撤下两个已由真实方法替代的诊断入口，并补齐五条可见原版栈帧。

`original-code-only-delta-source.py` 将这类批次的条件变成明确检查：独立重放完整选集差异，要求命名空间不变、每个方法都有真实入口与方法体，拒绝构造器、初始化器和隐藏的元数据依赖。其他批次仍须走对应的完整集成流程。

## 验证范围

- 普通方法批次检查拒绝 13 种身份、元数据和函数缺失问题；诊断退役检查重放两个实际入口及全部保留源码，拒绝七种损坏。
- 真实 `getStandardStrength(I)I` 汇编通过 30 个受控原生调用，覆盖强度档位边界、负数以及非零高 32 位。类初始化和 Trace 服务由对照汇编提供；未执行该用例的分配与异常分支，也未将它计作完整运行时或游戏启动。
- 三个改动汇编单元均通过实际/规范两次汇编及完整非调试 COFF 比较。实际 EXE 共 554 个对象：替换两个、新增一个、保留 551 个，源码所有者为 272 个。
- 主 PE 检查完整物化三个改动对象和九个相关保留对象，验证重定位闭包、初始 BSS、节权限和 Windows x64 展开信息。新停点的来源另行物化保留的 SecureRandom 代码对象；合计 13 个不同对象，没有宣称全部 554 个对象均重新物化。
- 未调试入口自然退出，退出码 86，没有超时。Main 标记为 `1/1/0`，清理标志为 7，原生错误及残留监视器为零。

命名空间、90 个根跨度、72,913 个普通引用根和 518,979 行完整 Trace 元数据保持原状。原版可见 StackTraceElement ROM 从 90,625 增至 90,630 条。这些数量不表示游戏执行覆盖率。

## 当前原版停点

只读硬件观察确认首次错误位于 `java/security/SecureRandom.nextBytes([B)V`，UID 57005、PC 17、调用深度 6、Context 种类 45057、待抛引用为零。原始指令为常量池项 245 的 `invokevirtual SecureRandomSpi.engineNextBytes([B)V`，实际诊断目标是 `sun/security/provider/DRBG.engineNextBytes([B)V`，UID 141246，其九字节原版 Code 尚未进入选集。

观察只更改调试寄存器，没有修改游戏代码、Context 或 Java 数据。它证明启动进入下一段真实随机数调用流程，不证明随机字节已经生成、熵源 SAM 已执行或游戏启动完成。

下一步接入实际 `engineNextBytes` 入口，并按真实依赖检查相关重载、播种和重播种方法。具备已验证参数规则的 119 个其他 Lambda 站点仍只是前一轮的来源候选，不计入本轮运行或命名空间。

本地回执位于忽略目录 `.boom/drbg-algorithm-selection-v791-a/`：

- `original-code-a/verification.json`、`code-only-tests-a/verification.json`：完整原版方法来源及批次范围。
- `diagnostic-retirement-tests-a/verification.json`、`code-machine-a/verification.json`：诊断退役和真实汇编。
- `strength-native-a/verification.json`、`frames-machine-b/verification.json`：受控原生调用及可见栈帧。
- `image-a/verification.json`、`PE-a/verification.json`、`run-a/strict-reports.json`、`frontier-a/verification.json`：当前实际图和运行。
- `next-source-stop-a.json`、`retained-SecureRandom-Code-PE-a/verification.json`：下一原版停点及其实际代码存储。

原版输入、生成物与临时脚本不提交到 Git。历史清理仍待处理：自动审批以 `blocked by policy` 拒绝六个旧产物的删除，没有删除或计入回收空间。
