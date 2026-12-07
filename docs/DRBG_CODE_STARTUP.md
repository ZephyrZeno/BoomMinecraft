# DRBG 原版构造器代码接入

实际原生入口已越过 `DRBG` 构造器的未翻译停点，进入原版方法并到达 PC 26。下一处停点是该指令调用的 `PrivilegedAction` Lambda 工厂。**构造器尚未完成，完整游戏启动、世界、汇编 Vulkan 与游戏内多核/GPU/内存优化仍未完成。**

前一个实际基线及诊断边界见[构造器调用表同步](CONSTRUCTOR_SELECTION_STARTUP.md)。本轮补入原版 Java Code，未把诊断入口当作方法实现。

## 原版代码与存储

自研后端的既有原版输入及缓存汇编按声明、完整 Code 摘要和完整过程源码重放，新增 25 个原版 Java 方法、6 个原版类状态及其真实依赖。包括 DRBG 构造器、配置与实现选择、原版 Lambda 目标和相关参数、枚举及提供者方法；所有旧选集事实保持原状，没有增加 Java native 实现或使用 JVM/GraalVM 回退。

新类状态包含真正的 Java 初始化器。初始描述符保持未初始化，新增静态字段与失败引用使用实际零初始化存储，没有预置初始化成功：

| 项目 | 本轮变化 |
| --- | ---: |
| 普通引用根 | 72,899 → 72,913 |
| 新增引用根 | 14：8 个静态引用、6 个失败引用 |
| 新增标量静态字段 | 2 |
| 静态字段目录 | 50,459 → 50,469 行 |
| 原版可见栈帧 ROM | 90,599 → 90,624 条 |
| 完整 Trace 元数据 | 518,973 行，保持原状 |

两个栈元数据数字属于不同范围，均不表示执行覆盖率。类型、字段和方法编号容量保持前一轮数值。游戏侧代码、存储及运行时服务仍为汇编，Python 只参与构建和验证。

## 构造器依赖闭合

新类状态使目录中的 10 个构造器入口可用。其中一个构造器此前尚未进入方法选集，最初链接因此暴露缺失引用。

`scripts/original-constructor-code-roots-source.py` 从目录变化中发现新暴露的未翻译构造器，输出原版 Code 根；缓存编译器不能生成的 Code 会明确报告需要后端工作。该检查发现 UID 141167，将其送回同一条原版依赖选择流程；更新后的目录达到闭合，正式链接前再次检查。

`scripts/original-constructor-pending-retirement-source.py` 仅撤下由实际汇编代码替代的旧构造器诊断。本轮撤下 3 个，保留 42,472 个；共享错误保护代码和每个保留过程保持原样，并能还原整个旧源码。另撤下 6 个已补齐的类初始化诊断，保留尚未支持的协议与延迟目标的明确停点。

## 实际验证

- 25 个方法及其初始化、分派和数组复制过程按原始 Class、Code、缓存 IR 与汇编逐项核对；相关代码、元数据与栈帧对象均通过成对完整 COFF 比较。
- 退役测试核对全部 42,472 个保留诊断过程并拒绝 9 种损坏；构造器根检查重放实际缺失引用与闭合结果，拒绝 6 种损坏，并验证未生成 Code 会明确报告。
- 最终 EXE 含 548 个对象：替换 5 个、新增 3 个、保留 540 个，源码所有者为 266 个。完整物化全部 8 个改动对象和 8 个相关保留对象，核对具名重定位闭包、BSS、节权限和 Windows x64 异常展开；没有宣称全部对象都重新物化。
- 未调试的原版入口自然退出，退出码为 86，没有超时。Main 标记仍为 `1/1/0`；资源清理标志为 7，原生错误和残留监视器计数为零。

只读硬件观察确认首次停点为 `sun/security/provider/DRBG.<init>(SecureRandomParameters)V`，UID 141243、PC 26、调用深度 17、Context 种类 45057、待抛引用为零。该 PC 对应原始 `invokedynamic` 常量池项 7。完整构造器 Code 为 849 字节，SHA-256 为 `4c556f7e1111f5fb2d17041203a844f1768b0767a6b63efc665a826850134b91`。

当前原版代码对象、诊断对象、诊断目录行及实际错误写入指令均绑定到当前 EXE。观察只修改调试寄存器，没有写入游戏代码、Context 或 Java 数据。这证明执行到该原始指令，不证明构造器返回或 Lambda 已创建。

## 下一步与回执

先接入 `PrivilegedAction` 工厂及其 `lambda$new$0()String` 目标的调用适配；目标 Code 已进入选集，当前引用类型规则能够识别该原始站点。随后还需处理 `AbstractDrbg` 常量池项 321 的 `EntropySource` 工厂，其静态目标签名为 `(IIIZ)[B`，现有通用引用参数规则尚不支持，需要补齐原始整型/布尔参数语义。

本地回执位于忽略目录 `.boom/drbg-constructor-v788-a/`，原版输入与生成物不提交到 Git：

- `original-code-b/verification.json`、`original-code-machine-b/verification.json`：原版选择、来源重放和实际汇编。
- `components-source-b/verification.json`、`components-machine-b/verification.json`：类状态、静态存储、目录与分派。
- `constructor-Code-closure-a.json`、`constructor-root-tests-a/verification.json`：链接前闭合检查及回归测试。
- `constructor-stop-retirement-current.json`、`retirement-tests-a/verification.json`：诊断退役与保留源码检查。
- `frames-machine-b/verification.json`、`handlers-machine-b/verification.json`：原版栈帧与异常表。
- `image-b/verification.json`、`PE-a/verification.json`：当前实际映像与物化范围。
- `run-a/strict-reports.json`、`frontier-a/verification.json`、`next-source-stop-a.json`：未调试运行、首次停点和原版调用来源。

此前无引用产物的删除仍被自动审批拦截。本轮没有重试删除，也没有计入已释放空间。
