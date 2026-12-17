# Windows 虚拟内存对象的获取路径（v1151）

三次无账号启动均通过了[原有停点](MEMORY_READERS.md)，服务端在调用 `WindowsVirtualMemory.getVirtualMax()` 时退出，尚未就绪或创建世界。

## 从接口调用到原版方法

[上一版](MEMORY_READERS.md)停在服务端方法 175562 的字节码偏移 2。原版程序通过 `GlobalMemory` 接口调用 `getVirtualMemory()`，当前的 Windows 实现为 `WindowsGlobalMemory.getVirtualMemory()`。本轮已用自研后端编译这段原始字节码并替换对应的诊断入口。

| 执行位置 | 链接检查 |
| --- | --- |
| 外层接口调用 | 8 行接收类型中，Windows 实现指向原版方法 522847 |
| 方法内偏移 1 | 从对象偏移 8 字节处读取 `vm` 引用 |
| 方法内偏移 4 | 调用 `Supplier.get()`，沿用 89 行原始记录和 803 行生成记录 |
| 方法内偏移 9、12 | 用原版 `VirtualMemory` 类型做转换检查，返回 64 位引用 |

[源码核对](../scripts/original-supplier-getter-source.py)从原始类解析字段、接口方法和返回类型。[新增的链接校验](../scripts/original-supplier-getter-linked.py)检查最终 x64 指令中引用的地址、参数传递、空指针和异常出口。两张分派表共 900 行。程序选入 95,250 个原始方法，链接 1,365 个目标文件，复核其中 163 份。

## 启动与测试

三次都以 `nogui` 从原生程序调用原版 1.21.1 服务端 `Main`，在方法 175567 的字节码偏移 13 命中诊断行 130060，进程自然退出，退出码为 86。每次完成 3 次 Windows 硬件查询、12 次属性读取与清理，原生内存分配和释放各 1,373 次。没有读取账号文件。

[新增测试](../tests/original_supplier_getter_linked.py)覆盖返回类型不匹配、继承字段偏移变化、调用位置错位和异常跳转被改动等情况。870 项专项测试和 2,805 项回归测试通过，两组有重叠。

## 下一步

[批量选择器](../scripts/original-interface-provider-batch.py)从同一调用类的接口调用中找到了 `getVirtualMax()`、`getVirtualInUse()`、`getSwapTotal()` 和 `getSwapUsed()`，再把共享依赖 `getPageSize()` 只加入一次。只有第一项来自运行时诊断。其余方法来自原始类和分派表，[测试](../tests/original_interface_provider_batch.py)核对了共享依赖、其他实现、错误行和批次容量限制。

5 个方法共 136 字节、54 条字节码指令，已经离线编译，每个目标文件都通过了两次独立汇编的一致性检查。所需的 23 个外部符号中已有 22 个，剩余一处 `Supplier.get()` 调用需要新增入口。后续还需替换 4 个诊断入口，接入这 5 个方法并重新启动。
