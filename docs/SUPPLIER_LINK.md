# 从 Memoizer 初始化到硬件信息查询（v992）

原版服务端用 `nogui` 启动时，6 个独立进程都越过了 [v990 的 Memoizer 停点](SERVER_NOGUI.md)，在调用 `oshi.SystemInfo.getHardware()` 时以退出码 86 结束。服务端还没有完成启动，也没有创建世界。

## 本次接入的内容

[上次生成的无捕获工厂](LONG_SUPPLIER.md)已链接到原生程序。它为 `oshi.util.Memoizer` 的类初始化方法提供 `Supplier<Long>`。生成的方法通过原版 `queryExpirationConfig()J` 取得结果，再调用 `Long.valueOf(long)` 装箱。

- [元数据检查](../scripts/normal-lambda-supplier-consumers.py)核对宿主、生成类、`Object`、`Supplier` 和 `Long` 的类标识。新增一个类型、三个方法和一个异常根槽，保留已有字段及隐藏类槽位。
- [分派检查](../scripts/normal-lambda-supplier-linked-source.py)确认 9 张表都保留了原来各行的顺序、目标和错误项。每张表只追加一个接收者。`Supplier.get()` 表由 874 行增至 875 行。其余 8 张表沿用原版 `Object` 方法，虚调用和接口调用都可能解析到这些方法。
- 新程序链接 1,087 个对象。核验工具从可执行文件读回 74 个变动对象，验证了分派表、78 个调用点的接收者约束、方法入口和 `nogui` 参数。针对表头、新行和约束的 1,608 个单字节改动都被拒绝，磁盘上的程序保持原样。
- 817 项开发工具测试通过，包括[类型和布局测试](../tests/normal_lambda_supplier_consumers.py)与[分派和重定位测试](../tests/normal_lambda_supplier_linked_source.py)。

## 下一处调用

6 次都在原版 `ac.a(Loshi/SystemInfo;)V` 偏移 1 的 `invokevirtual` 处记录了诊断行 129967。调用方已经执行，缺少的是目标方法。此前偶发的主类初始化前退出本次没有重现，原因仍待查明。

自研后端已把原始 `SystemInfo.getHardware()` 的 13 字节方法体翻译成汇编。5 个字节码位置均已核对，两次独立汇编的非调试节、符号和重定位一致。调试节记录了各自的目标文件路径，因此两个文件的哈希不同。偏移 4 的 `Supplier.get()` 调用还缺少对应的接口入口。这份新方法尚未链接或执行。

本次验证使用项目内独立工作目录和无窗口进程，未读取账号文件，也未回退至 JVM。运行记录证明启动走到了新的调用位置，无法单凭停点判断装箱方法是否实际执行或其返回值是否正确。
