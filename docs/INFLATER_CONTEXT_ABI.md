# Inflater 真实解压与隐藏类定义边界

Inflater 已完成真实注册和创建，原版进程中的汇编解压器实际产出 **16384 字节**。捕获的输出与独立 zlib 对照逐字节一致，两者都消耗 8161 字节压缩输入。

**完整原版、帮助输出、世界创建、汇编 Vulkan 游戏画面和游戏内多核/GPU/内存优化仍未完成。当前程序在日志库初始化中的隐藏类定义边界退出 70，Main 尚未调用。**

## 四处汇编判断修正

上轮异常链中的 `Inflater has been closed` 已通过真实入口定位：初始化注册和操作 1（创建）都被调用，但 Context 的第四个 QWORD 非零，旧判断直接跳过处理。两个入口的 kind/pending 均为零，注册状态和字段映射仍为空。

新增 `scripts/inflater-context-abi-source.py`，只修正注册内核三处、文件数组服务一处判断，pending 改查偏移 16，偏移 24 的执行元数据保持。原始 `inflater_ids.asm.inc` 与 `inflater_rw_service.asm.inc` 不变，整份来源可逆变换回原文。字段验证、发布、解码算法、句柄所有权、租约、异常、字典与直接缓冲区的原有支持边界保持。

`tests/inflater_context_abi_native.py` 使用旧、新实际 COFF 的受控 DLL，覆盖注册入口与十个服务操作值的零/非零元数据、清洁/已有 pending/已有错误，共 132 项原生入口断言通过；两种来源各六项伪造证明被拒绝。这些受控测试在无效 pool/argv 处停止，不算作解压或完整游戏测试。

## 实际注册、创建与解压

当前原版进程的注册返回点显示状态 2、finished/needDictionary 字段映射非空；创建返回点显示非零逻辑句柄。两处 Context 健康、pending 为空，执行元数据保持非零，没有预填注册或句柄。

解压返回点读取到操作 5、raw DEFLATE、输入可用 8192 字节、输出容量 16384 字节，实际消耗 8161 字节、产出 16384 字节，状态 2（输出已满）。独立开发对照在原生进程退出后使用 Python zlib 检查捕获字节：输出和消耗量一致。Python/zlib 没有接入游戏运行时，也没有替换游戏返回值。

这证明一段真实解压调用正确产出数据，不表示整个流、全部 JAR 条目、游戏或世界验证完成。捕获字节和生成类保存在忽略目录，没有提交到 Git。

最初两个解压观察器误将 Job96 的长度与输出指针位置混淆，断言失败；修正观察器的字段解析后，第三次读取成功。每个缓冲区仍限制为 65536 字节，总读取预算不变，游戏指令、数据和 Context 均未修改，失败尝试不计为成功证据。

## 当前实际图与停止点

实际图保持 586 个对象、306 个元数据所有者，替换一个 Inflater 注册元数据对象和一个非元数据服务对象，保留 584 个对象。两对独立汇编产物完整比较 COFF，共享不可变输入避免重复存储 19495 字节。

命名空间保持 116032 类型、548778 方法、196423 字段；UFST 50495 行/72952 普通静态根、93 全部根跨度、83 选定跨度/54425 单元、91061 可见帧、518985 Trace 行均保持。文件所有者 4096 单元根库仍绑定 Entry。没有新增 Java Code、类型、字段、根或导出。

主 PE 回执完整核对 14 个唯一对象。为定位下一处失败，另完整核对保留的隐藏类定义内核，共 15 个当前唯一对象；均核对指令、数据、重定位、初始 BSS、展开信息和命名重定位闭包，没有宣称全部 586 个对象重新完成全段核对。诊断别名对象保持原始段内容一致，未接入游戏图。

程序自然退出 70、无超时，System 三阶段完成、Main `0/0/0`、stdout 为空，清理标记 7、原生错误和持有监视器均为零，资源及原生内存所有者检查通过。上轮 kind 4 的错误终止覆盖缺口没有在本轮单独修复。

最终报告的 UID 507885/PC 0 对应日志库 `ClassLoaderContextSelector.createContext`，不能直接当作根因。硬件观察确认首次 kind 20 写入来自 HCD6 隐藏类内核；另一次观察在完整比较现有 40 个模板失败后、写入错误之前，捕获真实定义请求：

- 名称：`org/apache/logging/log4j/core/util/WatchManager$$InjectedInvoker`。
- 原始 Classfile：504 字节，SHA-256 `38c9b92c1b4eb97cf073fe244972c7c700043db0ef4413e25c95e39c4746958b`。
- lookup 类型 51844，加载器 2、模块 44，初始化为 1、定义标志为 3，ClassData 为同一个 lookup Class。
- Classfile 内部名为 `InjectedInvoker`，包含原始 `invoke_V`、`reflect_invoke_V` 两个方法。

请求、对象和 Classfile 均来自当前进程，只修改了调试寄存器。接下来要核对原始宿主与调用域来源，翻译这两个方法并分配独立身份；本轮没有为新定义放宽模板比较，也没有新增命名空间或声称定义已成功。

## 后续与存储

继续完成这个 InjectedInvoker 定义域及后续原版启动依赖，再推进帮助、世界、客户端和汇编 Vulkan。未使用 Computer Use、JVM/GraalVM 回退、账号文件或新工具，未执行世界测试。辅助进程无窗口运行。

本轮没有删除操作，未重试以前被自动审批拒绝的清理目标；原版输入、存档、当前依赖和必要回执保留。

## 本机回执

材料位于忽略目录 `.boom/inflater-context-v813-a`，实际图为 `image-a`，主 PE 回执为 `PE-a`，实际运行和严格报告位于 `run-a`。

| 回执 | SHA-256 |
| --- | --- |
| `context-source-a/verification.json` | `6c489d92aa41846c7ece50fac0377a20d0c8304ae465a4a83e7c66ad7100d1c7` |
| `context-tests-a/verification.json` | `f5e6123fa912142b9f3eb190ca305978d4c20873f09cf48f6aff7d1d68fd5d43` |
| `context-machine-a/verification.json` | `38b7d6d5b1c1740fadc1974b8fd43648bf5b47914a67a2c25ac0764e1f29511f` |
| `image-a/verification.json` | `a9835016876465f14a1ad9688303ab12b026f08ea3dacf2dc39758e957187ec2` |
| `PE-a/verification.json` | `e7ad49e92ced38c74bd813ca681e1bcdac2a9058b4b03d212d00f6a7a54aa7eb` |
| `run-a/strict-reports.json` | `b0ba38fbaf11a3afaece56db9dc0fa2f432a28c7f834fa36f317b7f43349deae` |
| `run-a/execution.json` | `fa50042a516139deec88df0427129b11ec2c83885e4dee97da5049173c9bd503` |
| `entry-scope-a.json` | `f2e4e0fff65e7c3007e4e51c568a5dd93f78863f5632f29f075f8541461a1a8a` |
| `Inflater-entries-PE-a.json` | `53789b374cc9d6b383734951922ac9e85218ddc9ad21bbb69abed0da9419d284` |
| `ids-entry-observation-a/verification.json` | `aedad29f42a6ba80c2754a4dd019e3062b06fae56d11fce8a200f4056326e8ab` |
| `service-entry-observation-a/verification.json` | `ae79511ff6bafd6b61c38ab7b7a5f38ab0e12186f3d9492532878fce26e81203` |
| `native-return-labels-a.json` | `2ff9ea526b4a567874fe77b3f2d0db0c6ed17fc3da50a77860803a08e518d013` |
| `ids-return-observation-a/verification.json` | `452304651a322859a2442a89ee2ba81a4661e2842ac50e822a20866037c62dcb` |
| `service-return-observation-a/verification.json` | `1c72f6c003193992beda7d483a93364c207b90fa65c6f1ec61ebde24db92d436` |
| `decode-result-observation-c/verification.json` | `2f061c6612bf8055452a7396cfa9c51f3d9336a6fbacdd8cbfa52098266cbc9f` |
| `independent-decode-a.json` | `94a86fcc22cdc5abec83b81d82ed457c56666ae41193f226d0f21b68a71ff25c` |
| `first-kind20-a/verification.json` | `56ccdbc85bf496e98acbe4bc7902a200b6fff3185c3e99fc4f52266f8fd65d68` |
| `hidden-stop-PE-a.json` | `aa1eed27389ea821b8e753350047ff64bdd55f7ce05a6b282e47be6e77b3451e` |
| `hidden-request-a/verification.json` | `dd78a664683f3f6fbb0ad9f9239033178c024a1fe0a616f4890bc062c0d1289e` |
| `captured-hidden-Class-a.json` | `e2d09ab702e686348438082608df2e3fdccc0e1a6f3ae41a3cfb62ee8c90c656` |
| `next-hidden-definition-a.json` | `59063adcee770335ae3dd127ef3d3ce82c70fe2358627edcf8641bd5c6cb58db` |
| `context-effective/handoff.json` | `81e9ec57cd61d1b1b7d62c2952b0674ed6407743c41db5a30dcb4661d77f3ec5` |

前一轮：[Perf 运行时修正与 Inflater 异常](PERF_CONTEXT_ABI.md)。
