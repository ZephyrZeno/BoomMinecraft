# 性能计数器接口的字段读取（v1158）

三次无账号启动均进入原版 1.21.1 服务端 `Main`，越过上次的 `getInstance()` 停点，成功加载 Windows 性能计数器库 `pdh.dll`。现在 `Pdh.INSTANCE` 初始化失败，服务端尚未就绪。

## 从一次实际调用发现四个方法

[上一版](VIRTUAL_MEMORY_ENUMS.md)的三份启动报告都在 `PerfCounterQuery.queryValuesFromPDH` 的字节码位置 74 指向 `PagingPercentProperty.getInstance()`。同一方法在位置 84 调用 `getCounter()`。两个调用都通过 `PdhCounterProperty` 接口分派。

[批量选择器](../scripts/original-int-getter-batch.py)现在可以接收同一接口的其他实现类。本次从上一批已通过校验的枚举中选取另一个实现。选择器核对类加载器、来源归档、原始类摘要和已选类状态，再按实际分派表检查接收者对应的方法。仅接受直接声明、类型一致且不涉及同步或 volatile 的简单字段读取。原有单类选择和方法数量上限仍然生效。

| 接收者 | `getInstance()` | `getCounter()` |
| --- | --- | --- |
| `PagingFile$PagingPercentProperty` | 521319，旧版实际命中 | 521320，同一调用类推导 |
| `MemoryInformation$PageSwapProperty` | 521310，接口表推导 | 521311，接口表推导 |

四个方法共 20 字节原始代码，12 个字节码位置。自研后端生成 Win64 汇编，四个方法的独立汇编对照均通过。原来对应的四个诊断入口已替换为原始方法实现。本次主程序选入 95,261 个原始方法，包含 JDK 和依赖库。汇编运行时 DLL 保持不变。

## 链接与运行

[链接检查](../scripts/original-getter-group-linked.py)区分调用指令和接收者。两条调用指令对应四条接收者路径，两张表保留全部十行。四个方法入口及字段读取地址各自独立。每个方法都通过五项错误地址拒绝测试。静态分派检查无法证明四个方法都运行过。

本次链接复用 1,378 个目标文件，替换三个，新增一个。链接器仍报告入口导出警告 LNK4216。已在最终可执行文件中确认程序入口和 `nogui` 参数。

三个隔离进程均自行退出，退出码为 70。`PerfDataUtil.<clinit>` 在字节码位置 39 读取 `Pdh.INSTANCE`。`Pdh` 的初始化失败记录指向 `Proxy$ProxyBuilder.defineProxyClass` 的位置 122，原始指令调用 `JavaLangAccess.defineClass`。三次均无未编译方法诊断行。全程未读取账号文件，未使用 JVM 或 GraalVM 回退。

每次均完成 119 项注册表请求和两次 Windows 性能信息读取。六个系统库均已释放，原生内存分配与释放各 1,392 次。错误退出前记录的两个监视器均已释放。三次就绪类数量分别为 2,732、2,731、2,733，差异原因待查。除 `Pdh` 和 `PerfDataUtil` 外，类 5112 和 51463 的失败记录仍然存在。

下一步需要核对首次失败位置和实际请求的动态代理类字节。当前记录只定位到了类定义调用，还无法确认具体失败原因。

## 回归测试

[原始方法选择](../tests/original_int_getter_batch.py)和[链接验证](../tests/original_getter_group_linked.py)新增十项测试，覆盖共享指令、跨加载器与归档隔离、已选方法、字段限制、接收者错配及缺失分派行。69 项相关测试、343 项定向测试和 2,880 项回归测试全部通过，三组有重叠。
