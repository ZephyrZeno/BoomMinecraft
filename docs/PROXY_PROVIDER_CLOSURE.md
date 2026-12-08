# 代理类的原版方法依赖扩展

代理类的完整虚调用目标继续通过自动选择器批量展开。本轮新增 **4,025 个原版 Java 方法、11,038 个汇编过程**，5 个单元均完成实际／对照配对汇编；原有两批 374 个方法保留。**所有这些依赖对象仍未安装到游戏图，生成代理类和完整游戏启动尚未完成。**

## 自动提取与来源保留

[`original-provider-frontier-source.py`](../scripts/original-provider-frontier-source.py) 从完整延迟目标和依赖记录提取下一批原始方法根，重新读取锁定的原始 Class，核对声明槽、加载器、访问标志、名称、描述符和 Code 哈希。已选择方法必须保留完整入口及方法体的来源摘要；native 和 abstract 声明进入独立清单。

[`original-provider-frontier-contracts-source.py`](../scripts/original-provider-frontier-contracts-source.py) 保留特殊调用等非方法依赖，避免未知类别被丢弃或被当成已实现。实际展开过程中出现同一 native 方法的多个原始调用者，例如 `Thread.holdsLock`；[`original-provider-frontier-call-sites-source.py`](../scripts/original-provider-frontier-call-sites-source.py) 对这些记录核对同一个目标声明，分别保存完整调用来源。目标声明矛盾仍然报错。

当前 599 个实际对象的符号目录已重新读取，并排除普通诊断和构造器诊断的占位过程。数组反射 `getLength`、`get` 的两个真实入口已在当前图中存在，因此无需重复生成。导出符号只能作为调用者独立核对后的输入，不能凭符号存在就宣布任意 Lambda 或其他特殊调用已经实现。

## 原版方法体

| 批次 | 新增原版方法 | 新增类静态状态计划 | 汇编过程 |
| --- | ---: | ---: | ---: |
| a | 321 | 25 | 1,067 |
| b | 591 | 52 | 1,717 |
| c-replay | 815 | 35 | 2,197 |
| d | 921 | 72 | 2,426 |
| e | 1,377 | 96 | 3,631 |
| 合计 | 4,025 | 280 | 11,038 |

每批以前一批的未安装来源计划为前缀，保留所有原有方法、数据和过程事实。Code 再次从原始 Class 和自研编译器缓存中核对，汇编单元中的入口、方法体、调用适配和初始化过程均保留具体来源。旧方案中的 28 个类静态状态计划也未被当作已运行的状态。

部分 Netty 可选日志适配方法引用原版输入中缺失的 `org/apache/commons/logging/Log` 或旧版 `org/apache/log4j/Logger`。选择器保留其真实前端诊断，继续处理可生成的方法；没有为缺失库伪造类，也没有把未生成的请求加入已提供符号集合。这些方法后续需要真实的延迟解析与错误路径处理。[后续定向重编译](ORIGINAL_METHOD_REPLAY.md)已为本清单中的 12 个方法生成保留延迟解析的汇编；运行时桥接和方法准入仍未完成，本页保留当时的缓存清单。

## Lambda 来源规则

之前 15 个 Lambda 依赖中，11 份已有来源契约及生成 Class 字节保持一致。本轮新增三个可生成契约，来源就绪数量为 14，另有 1 项仍待处理：

- `GSSException` 的同宿主 private REF5 引用：[`normal-lambda-private-own-virtual-source.py`](../scripts/normal-lambda-private-own-virtual-source.py) 使用独立版本的规则，保留原有 private REF7、公开虚调用、模块、加载器及调用者敏感检查。生成访问上下文仍要求真实隐藏 nestmate 准入。
- `ClassUtils` 的带引用捕获的 `IntFunction`：复用已有精确原始类型规则，保留 int 参数和原始静态目标。
- `Stream.of` 的引用数组适配：[`normal-lambda-array-covariance-source.py`](../scripts/normal-lambda-array-covariance-source.py) 核对原始数组类型并递归检查组件关系；原始类型组件不进行数值转换。访问、模块与加载器检查沿用现有静态规则。

剩余的是 `Class.getDeclaredMethods` 方法引用，需要真实调用者绑定。14 份来源就绪的 Class 尚未分配身份、编译为机器码或接入运行时；它们不代表 14 个 Lambda 已能在游戏中执行。后续方法展开还发现了更多 Lambda，因此来源就绪数量不等于全部缺口数量。

## 当前验证与剩余范围

24 项相关源码测试通过，覆盖原始方法身份、native／abstract 隔离、重复调用者、冲突声明、未知依赖保留、数组组件关系、private REF5 规则边界及虚假的完成声明。5 个新代码单元执行 10 次 ML64 汇编，完整非调试 COFF、符号和重定位一致；实际和对照对象独立生成。

累计原版依赖候选现有 4,399 个方法、308 个类静态状态计划和 7 个配对代码单元。它们仍需分派、异常、字符串拼接、Class literal、类静态存储、帧和其他元数据接入，随后才进行新图链接、PE 验证及自然入口执行。

最后一批之后的完整依赖审计仍列出：

| 待处理项目 | 数量 |
| --- | ---: |
| Java 方法根 | 1,642，其中 1,630 个前端已有汇编、12 个尚未生成 |
| native 或 abstract 声明 | 60 |
| invokedynamic 契约 | 64 |
| signature-polymorphic 契约 | 3 |

这是本轮完整输入集合上的剩余清单；继续展开会发现新的依赖，不作为最终工作量或启动时间估计。原始代理类的可执行 policy 4 资格尚未授予，当前候选定义行仍为 policy 0。

本轮没有新的游戏图链接或入口运行，生产图仍为 599 个对象、319 个元数据所有者。[上一阶段的隔离定义验证](BOOTSTRAP_ORDINARY_CLASS_DEFINITION.md)证明原始 `Proxy`、`Annotation`、`Retention` 的真实 VM 定义事务，没有证明生成代理类或游戏启动成功。账号、世界、桌面、图形和整场游戏性能测试均未执行；辅助进程全部无窗口启动。

本地回执位于忽略目录 `.boom/proxy-provider-closure-v829-a`：`original-code-a/b/c-replay/d/e` 为方法来源及独立 Code 重放，`Code-machine-*` 为配对汇编，`lambda-discovery-a` 为保留旧来源的 14 份 Class 契约，`frontier-audit-a` 为最后一批之后的完整剩余依赖清单。
