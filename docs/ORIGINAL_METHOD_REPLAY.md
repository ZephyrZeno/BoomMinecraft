# 原始方法定向重编译

## 当前结果

新增开发命令 `boom-original-replay`，直接读取锁定输入和完整原版 IR，使用当前自研字节码到汇编后端重编译指定方法。它不执行 Java，也不改变玩家启动界面。

[上一轮依赖清单](PROXY_PROVIDER_CLOSURE.md)中的 12 个未生成方法现已全部生成汇编：

| 原始类 | 方法数 | 原始方法 UID |
| --- | ---: | --- |
| `DefaultOpenSslKeyMaterial` | 1 | 284628 |
| `OpenSslPrivateKey` | 1 | 285129 |
| `CommonsLogger` | 5 | 290019、290024、290027、290029、290030 |
| `Log4JLogger` | 5 | 290210、290215、290218、290220、290221 |

完整名义类型目录仍为 53,660 个类、530,837 个方法。请求列表没有重新编号；原始 Class、Code、常量池及声明身份均重新核对。没有添加缺失的可选库或以空方法替代原始代码。

**这些是未链接的原始方法候选，不是已安装的运行时方法。** 生产游戏图没有变化，完整原版启动、进入世界及整场游戏性能验证仍未完成。

## 延迟解析

旧编译缓存把可选库类型缺失视为整方法失败。定向重编译复用当前后端已有的延迟类型和解析失败指令，在原始使用位置保留异常路径：

- 之前的字段读取、分支和可到达指令继续按原始字节码生成；不是把整个方法改为一个错误返回。
- 原始 PC、方法 UID、常量池索引、操作码和目标描述符保留在调用绑定中。
- 同一常量池引用的重复绑定保留；仅完全相同的事实可以汇合，冲突绑定仍报错。
- `invokeinterface` 的常量索引从原始接口调用操作数读取，不误当作普通 `Constant` 操作数。
- 在已确定终止的解析错误之后，不把不可达后续调用误记为实际机器码导入。

12 份输出包含 12 个实际缺失类调用点，共用 8 个外部解析桥符号。相关声明涉及 Netty tcnative、Commons Logging 和旧版 Log4J 的可选类型。报告中的 `implemented=false` 保持不变。

汇编生成不等于缺失类错误处理已就绪。完整类路径的否定证明、当前加载器／模块／动态定义状态绑定、真实 `NoClassDefFoundError` 及其原因链仍是运行时准入条件；仅发现目录中没有某个类型，不作为这些条件的完成证据。

## 实现与验证

- [`original_replay.rs`](../src/compiler/original_replay.rs)：完整锁定目录、原始方法请求及当前后端输出。
- [`boom-original-replay.rs`](../src/bin/boom-original-replay.rs)：开发命令入口；输出逐方法诊断，部分失败不会伪装成全部完成。
- [`original-method-replay-source.py`](../scripts/original-method-replay-source.py)：用独立 Class 解析器重新核对 Code、异常表、调用位置和绑定。
- [`original_method_replay_source.py`](../tests/original_method_replay_source.py)：来源校验的正反例测试。

验证结果：

| 验证 | 结果 |
| --- | --- |
| Rust 库单元测试 | 305 项通过，含 7 项新身份校验及 7 项已有延迟解析回归 |
| 独立来源校验测试 | 14 项通过 |
| 原始方法重编译 | 12 / 12 生成，0 失败 |
| 配对 ML64 汇编 | 12 对、24 次；完整非调试 COFF、符号及重定位一致 |
| 增补测试前后生成的汇编 | 12 份字节完全一致 |
| 新方法链接、入口执行、游戏启动 | 未执行 |

机器对象的导入检查同时读取当前实际对象图与汇编运行时 DLL 的真实导出，排除两个诊断占位符库。还缺少 8 个解析桥符号和 `Log4JLogger` 的 1 个静态存储符号；已有符号的名称可用性也不等于相应语义已获得准入。[后续隔离构造验证](MISSING_CLASS_RUNTIME_CONSTRUCTION.md)已生成 8 个适配入口，并通过真实原版异常构造与原因链测试；生产加载器资格及运行图接入仍待完成。

此前 4,399 个依赖方法及 308 个类静态状态计划仍是另一组未安装候选。本轮 12 个重编译结果单独记录，尚未合入那份选择计划；原有 1,642 个 Java 方法根清单也没有被简单减去 12 来冒充依赖闭包完成。

## 开发命令

以下是开发期命令，不是玩家界面的按钮。原版文件、锁文件、JDK 目录和 IR 须由项目准备流程生成，输出目录必须尚不存在。

```powershell
cargo run --offline --bin boom-original-replay -- --lock .boom/locks/server.json --jdk-base .boom/jdk-classes/server-v85-6d9bfa1091b543cea6b13d55b1c63c37/jdk-classes.json --ir .boom/translation-ir/server-v85-2a52b09a09944122baae25b0ddbd4e99 --requests .boom/original-method-replay-v830-a/requests-a.json --output .boom/original-method-replay-manual --workers 4
```

请求文件是 JSON 数组。每项必须包含 `class_id`、`method_id`、`class_sha256`、`code_sha256`、`name`、`descriptor`，从锁定的原始来源提取；不接受未知字段、重复方法或 native／abstract 声明。预算为 1–4,096 个方法、1–64 个构建工作线程。工作线程仅用于构建，不是游戏侧多核优化成果。

检查 `report.json` 的 `assembly_emitted`、`failed_methods` 和逐方法诊断；工具正常返回不代表所有请求都成功。`runtime_admission_complete` 与 `full_game_ready` 始终为 false。

本轮无窗口进程日志和来源回执保存在忽略目录 `.boom/original-method-replay-v830-a`：`compiler-b`、`replay-b`、`qualified-source-a.json`、`machine-a`、`import-frontier-b.json`、`library-tests-a`、`source-tests-c`。未运行 JVM、账号、桌面、世界或 GPU 测试。
