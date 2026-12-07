# 原版 OptionParser 方法批次与启动验证

自动依赖选择已将 `OptionParser.recognize` 和 `AbstractOptionSpec.options` 的完整原版 Code 接入自研汇编后端。真实原版入口执行到新翻译的 `recognize` 内部，下一处显式诊断是 `AbbreviationMap.putAll`。

**完整原版游戏、世界创建、汇编 Vulkan 游戏画面和游戏内多核/GPU/内存优化仍未完成。本轮没有证明 `recognize` 已返回，或完整 SHA、DRBG、随机字节结果已完成。**

## 原版代码与依赖

| 原版方法 | Class / UID | Code SHA-256 |
| --- | --- | --- |
| `joptsimple/OptionParser.recognize(AbstractOptionSpec)V` | 49532 / 489256 | `cba9862d57330f3bb5f6b675819834eab1358bdc41bc3765363f958a3ef3d985` |
| `joptsimple/AbstractOptionSpec.options()List` | 49515 / 489096 | `7703024cf50d1e6464fb7fc6c01d2c6e3cdb1897b3092a58d70c0a26d713918e` |

来源选择从实际停点出发，利用全部当前真实 COFF 定义，并排除仍为诊断占位的符号，独立重放原版 Class、Code 与缓存的自研汇编。新增六个过程、两处原版虚调用位置和一个完整原版分发表；没有新增 Class 状态、native 实现、命名空间 ID、静态根或异常表。

完整表保留两个尚未选择的目标：UID 489383 和 489444 的 `putAll(Iterable,Object)V`。两者均有原版 Code，本轮为其追加来源核对的显式诊断，未删减接收者，也没有空实现或成功返回。旧 `boom_m489256` 诊断过程可逆移除，其余旧过程和诊断行保持。构造器目录重新计算后全文不变，Code 根已达到当前批次固定点。

诊断移除测试通过七项拒绝检查；未选择目标测试通过十项拒绝检查，覆盖完整目标清单、原版 Class/Code、完整调用表、旧来源逆变换和逐过程保留。

## 实际图与核对范围

当前为 575 个对象、295 个元数据所有者：新增两个、替换两个、保留 571 个。四对实际/规范汇编独立组装后完成完整 COFF 比较。当前 PE 完整核对 25 个对象（四个变更、21 个保留），包括实际 Entry、JCLS、Trace、UFST、GET/SET、目录根、捕获熵源失败根及原版 SET 目标；其余对象按引用目标核对，没有宣称全部重新完成全段验证。

同次链接 map 的地址只作为候选，仍须通过完整字节、重定位、初始数据、BSS 和展开信息检查；成熟 PE 校验器保持不变。WinSock 五个序号导入与八项拒绝检查通过。

命名空间保持 116031 个类型、548775 个方法、196423 个字段和 110145 行运行时记录；全部根跨度 92 个，选定组件 82 个跨度、54424 个单元，普通静态根 72930、静态字段行 50481。GET 八处、SET 两处和 Trace 元数据 518982 均保持。可见原版帧增加两个至 90712，PE 导出为 65295。这些计数不是执行覆盖率。堆仍为 explicit/quiescent 非移动模型，不支持 native 与 GC 重叠执行。

## 真实原版入口与下一停点

实际程序自然退出 86，没有超时。Main 标记 `1/1/0`、清理标记 7，原生错误码和退出后持有监视器均为零；严格报告通过，目录句柄、根和缓冲租约平衡。

只读硬件观察确认首次 Context 来自新选择的原版 `recognize`：UID 489256、PC 9、深度 4、pending 0。该位置是 CP 50 的 invokeinterface，原版声明为 `OptionNameMap.putAll(Iterable,Object)V`，完整调用表实际选到：

| 下一边界 | 当前结果 |
| --- | --- |
| 原版目标 | Class 49548，`joptsimple/internal/AbbreviationMap.putAll(Iterable,Object)V`，UID 489383 |
| 诊断 | 行 138331、类别 1、`boom_m489383` |
| 首次与最终错误 | kind 45057；调用者 UID 489256、PC 9 |
| 后续工作 | 选择此原版 Code 及依赖，并结合另一完整表目标 489444 批量推进 |

观察只修改硬件调试寄存器，没有改写机器码、Context、Java 数据或返回值。上一轮捕获 HashDrbg 的实际工厂返回回执保留为历史证据，没有另行宣称本轮重新观察了该返回或原版熵源输出。

## 本机回执与空间

生成物与回执位于忽略目录 `.boom/option-parser-code-v803-a`。辅助进程无窗口运行；未读取账号或令牌，未创建世界，未使用 Computer Use 或 JVM/GraalVM 回退。

本轮识别了两个无引用链接副产物和十一份相同汇编，计划减少 533667070 字节存储。自动审批以 `blocked by policy` 拒绝了删除与硬链接替换操作，因此本轮实际清理为零，文件和待处理清单保留，没有换用其他方式重试。此前已完成的清理与此前拒绝的目标保持各自历史范围。

| 回执 | SHA-256 |
| --- | --- |
| `components-source-b/original-verification.json` | `b135fe98a229440dd35207be36a4043a78b77f2d00eb1ac167ec5cb0f19bfc51` |
| `components-source-b/verification.json` | `b094ae6083b792c2c6ca37c44bf6e0fd86b836c6133a4a8cf3c9931f132bfec0` |
| `components-machine-b/verification.json` | `44d8bc27353c724ca1c91461ce3160378b689956a577a82c72c38c8b19b1efdd` |
| `frames-machine-b/verification.json` | `569de0bfbd6f8b6cc721dd754e88e65dd7b475812e7d0247e1e2b3e19e3f0857` |
| `retirement-tests-a/verification.json` | `e967956a3722b32addde7fbb2a490ffd24b88979c48066ea3f2dbadb78eadf63` |
| `pending-tests-a/verification.json` | `67f2c9045bc6097e0a341e157e4ec03b1e2944c0590a44d43b59a4bb29971d5d` |
| `PE-a/verification.json` | `4c57d03ed5cf5cfec8d2b601beaad7b4815c173422ca896f0b2f6035e9b43d9b` |
| `run-a/strict-reports.json` | `ecf5ec9107d010b973b2a64563ea7934df60b105645d0ab881727ceb99b4e140` |
| `next-source-stop-a.json` | `cdf122d20f1556607de4b5e8941b913aae962bd6350cc74919916a3ae54607ee` |
| `cleanup-rejection-a.json` | `dbbea98e079cdae040afd68e9f12b2d3248ef13dd2ded26282b11b3cc734b950` |

前一轮：[捕获 HashDrbg 的原版熵源 Lambda](DRBG_CAPTURED_ENTROPY_STARTUP.md)。
