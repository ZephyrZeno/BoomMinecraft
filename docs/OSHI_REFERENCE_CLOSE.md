# OSHI 引用批量释放（v1165）

三次无账号原生服务端启动均越过了时间戳引用的 `close()`，进入 `PerfCounterQueryHandler.queryCounter()`。

## 将一次实际停点扩展为八个方法

[上一版](JNA_SAMPLE_TIME.md)在 `PerfDataUtil.updateQueryTimestamp` 位置 179 调用 `CloseableLONGLONGByReference.close()` 时退出。[批量选择工具](../scripts/original-release-batch.py)从这条实际调用出发，在相同类加载器、相同包中找出有已编译调用方的具体接收类型。每个候选都要通过原始方法体、指针类型、静态释放目标和分派记录的核对。

八个 `close()` 分别属于下列 OSHI 类型。

| 类型 | 接入的方法所属类 |
| --- | --- |
| `ByRef` | `CloseableLONGLONGByReference`、`CloseableHANDLEByReference`、`CloseableIntByReference`、`CloseablePointerByReference`、`CloseableSizeTByReference` |
| `Struct` | `CloseableHostCpuLoadInfo`、`CloseablePdhRawCounter`、`CloseableTimeval` |

自研编译器一次翻译八个原始方法，共 64 字节、32 个字节码位置。每个方法保留自己的指针读取入口。两张已有指针分派表共 856 行。最终程序选入 95,272 个带方法体的方法，包含 JDK 和依赖库。

## 链接检查

[静态调用检查](../scripts/original-retained-invocations-linked.py)核对了八处对 `Util.freeMemory` 的调用，确认都先进入类初始化入口，再进入原始方法体。包括上游调用在内，共核对 11 张表、1,893 行和 79 处上游调用。运行记录只能确认本次实际走过的路径，不能据此判定八个方法都执行过。

新增 [12 项批量选择测试](../tests/original_release_batch.py) 和 [6 项静态调用测试](../tests/original_retained_invocations_linked.py)。完整回归通过 2,959 项，其中含 465 项专项检查。链接仍报告 LNK4216 警告，导出入口已核对。

## 实际运行

三次 `nogui` 运行都进入原版服务端 `Main`。每次完成时间戳采样，随后在读取原始计数值之前以 86 退出。就绪类数依次为 2,738、2,737、2,738。类 5112 和 51463 仍有初始化失败记录。

| 每次运行 | 上一版 | 本版 |
| --- | ---: | ---: |
| 累计原生分配次数 | 1,399 | 1,399 |
| 退出清理前存活块数 | 1,352 | 1,351 |
| 退出清理前逻辑字节 | 22,053 | 22,045 |
| 清理后存活块数 | 0 | 0 |

三次在退出清理前都少了一块、8 字节，与释放时间戳存储相符。报告只记录总量，未记录单块内存的地址。

三次诊断行都是 136905，对应 `queryCounter` 字节码位置 41 的 `PerfDataUtil$PerfCounter.isBaseCounter()`。下一步接入这个布尔字段读取方法。

服务端尚未就绪。世界创建、客户端画面、启动器一键启动和游戏内性能仍需验证。
