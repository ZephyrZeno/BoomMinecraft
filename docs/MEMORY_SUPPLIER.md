# 为内存查询创建 Supplier（v1144）

[上一轮](PERFORMANCE_INFO.md)已离线翻译 `WindowsGlobalMemory` 构造方法偏移 5 所需的工厂。本轮把它接入无账号的原生服务端启动流程。

## 从构造方法到静态方法

[调用校验器](../scripts/normal-lambda-supplier-linked-source.py)识别无捕获、返回引用的静态方法引用。它核对宿主类、方法签名、原始代码摘要和已选入的函数。工厂创建对象时不读取系统内存，只有调用 `Supplier.get()` 才会执行 `readPerfInfo()`。

[合并工具](../scripts/original-dispatch-storage-merge.py)把 `Psapi` 类状态、静态字段和构造方法的变更应用到已扩展的分派表上。它先从同一份汇编复现原始方法的变更，再按唯一位置应用到新增接收类型的版本。反向撤销后，整份汇编与合并前的生成版本逐字节一致。

## 链接与检查

- 本次替换了 74 个目标文件，新增 5 个。程序仍使用原版 `Main` 和 `nogui` 参数，汇编运行时 DLL 与[上次实跑](GRAPHICS_FIELDS.md)一致。
- 原始方法增加 4 个，总数为 95,217。另有 3 个生成方法。新增 7 条栈跟踪记录，普通静态引用和初始化失败信息占用 2 个新根槽，生成类的初始化失败信息另占 1 个。
- [原始方法的 7 个调用入口](PERFORMANCE_INFO.md)涉及 7 张分派表和 1,478 条接收类型记录。生成的类加入 9 张表，涉及 86 处接收类型约束。验证覆盖工厂调用、构造方法、`get()` 到 `readPerfInfo()` 的调用，以及原始方法中的 3 条异常处理记录。
- 对照 152 份目标文件核对程序中的机器码、数据、重定位和栈展开信息。旧版显卡检查依赖的类名表已扩展，验证同时核对上版来源和新表中的实际引用。旧记录使用的脚本从提交 `14faa6b` 取回，并与原始摘要核对。

## 三次隔离启动

三个独立进程均执行了原版 `Main`，通过 `WindowsGlobalMemory.<init>` 的偏移 5，在偏移 21 以诊断码 86 退出。每次运行记录到的 515 次原生内存分配都已释放。没有读取账号文件。

偏移 21 处的工厂需要捕获当前对象。它创建的 `Supplier` 将在调用 `get()` 时执行 `createVirtualMemory()`。运行记录只证明程序走到了第二个工厂。第一处工厂对应的 `readPerfInfo()` 是否执行仍未验证，`Psapi.GetPerformanceInfo` 的分派表也还没有实现类。

[依赖分析](../scripts/original-captured-supplier-source.py)选出了 `createVirtualMemory()`、`WindowsVirtualMemory` 和 `AbstractVirtualMemory` 的构造方法。三者共 69 字节、29 个指令位置，已离线翻译并两次组装比对。22 个外部符号中有 18 个可用，仍缺 `WindowsVirtualMemory` 的类描述和构造方法偏移 5、20、35 的三个动态调用入口。这批方法尚未接入实跑程序。

专项测试通过 730 项，回归测试通过 2,665 项，两组有重叠。服务端尚未就绪，仍未创建世界或进入客户端主菜单。启动器全流程、Vulkan 画面和游戏内多核优化仍待验证。
