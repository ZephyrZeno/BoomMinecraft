# Windows 版本检查与处理器计数（v1039）

自研汇编程序已从[上一轮](PROCESSOR_SUPPLIERS.md)的 `WindowsCentralProcessor.initProcessorCounts()` 推进到 JNA 为处理器信息查询准备参数的步骤。最终版本 6 次无账号 `nogui` 运行中，5 次进入原版服务端 `Main`，1 次提前退出。尚未取得完整处理器拓扑、启动服务器世界或验证客户端。这里没有游戏内多核性能数据。

## 实跑结果

| 程序 | 运行次数 | 观察到的结果 |
| --- | ---: | --- |
| 接入处理器计数方法，未嵌入清单 | 1 | 进入 `Main`，3 次系统版本检查中有 1 次返回不匹配。与本机对照不一致，验证失败。 |
| 嵌入 Windows 兼容性清单 | 6 | 每次 3 项版本检查均匹配。均停在 `ByReference.<init>` 偏移 14，等待 `PointerType.setPointer()`，诊断行 134734。 |
| 再接入 `PointerType.setPointer()` | 5 | 每次均越过前一处调用，停在 `WinDef$DWORDByReference.<init>` 偏移 7、常量池项 5。首次诊断和主线程记录都是 136354，退出码 86。 |
| 同一最终程序的另一次运行 | 1 | 完成 3 个 System 阶段后，在 `MethodHandles$Lookup$ClassDefiner.defineClass` 偏移 57 退出，退出码 70。未进入 `Main`，FieldOrder 和 Kernel32 的代理类尚未就绪。根因未确定。 |

最终程序进入 `Main` 的 5 次运行中，原生内存均分配、释放各 50 次，清理后存活分配和租约均为零。当前程序有 1,191 个目标文件，选入 94,238 个 Java 方法，包含 JDK 与依赖库。

## 修复与验证范围

- 微软说明 [VerifyVersionInfoW 的返回值受应用清单影响](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-verifyversioninfow)。前两组使用相同的 1,190 个目标文件、运行时和导出列表。除输出路径外，只改变清单选项。原先对 Windows 10 的检查返回 0，错误码 1150。加入[兼容性声明](../native/entry/boom-vm-entry.manifest)后返回 1，与对照程序一致。
- [原生构建](../scripts/build-vm-entry.py)从所选 Windows SDK 定位清单工具。[校验器](../scripts/canonical-link-response.py)核对链接参数，并从可执行文件的资源目录读取编号 1 的应用清单，校验其内容。缺少清单和版本标识被改动的测试均会被拒绝。
- 接入 37 个原始方法、2 个类和 7 个静态根。对 34 处调用、28 张表、17,266 行分派数据完成可执行文件核对。[分派生成器](../scripts/original-dispatch-batch.py)将具名代理的实现加入两张原本为空的 Windows 接口表，保留原始表与错误行。这仅证明调用目标已经接入，尚未证明系统查询成功返回。
- 另接入 6 字节的 `PointerType.setPointer()`，核对 3 个调用点和 150 行接收类型，其中 124 行指向该实现。本轮 145 组共 1,416 项回归测试和 12 项 Windows 汇编及链接测试通过。

## 后续启动依赖

`DWORDByReference.setValue()` 的 13 字节原始方法体已生成汇编。已核对 3 个调用位置，其中 `IntegerType.intValue()` 和 `Pointer.setInt()` 的两个调用入口仍待链接。这批代码未进入上述运行。处理器相关方法仍保留 4 处未实现动态调用的诊断。
