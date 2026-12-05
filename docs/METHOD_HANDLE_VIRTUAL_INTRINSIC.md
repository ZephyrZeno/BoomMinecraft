# MethodHandle 虚调用的汇编分派

本轮为原 `MethodHandle.linkToVirtual` 接通独立的解析登记、签名缓存发布和带类型的汇编调用，使用当前镜像已有的原版虚方法分派表。游戏执行路径全部为汇编；Python 只负责启动前来源校验、生成和构建。

## 实现范围

[生成器](../scripts/method-handle-virtual-dispatch-source.py)将原始分派表的声明 UID 与当前 MHVR 来源记录连接，选出 12,183 个普通虚方法声明。每个声明生成一个原生叶入口，传递原声明持有类的两份类型约束，尾调用既有 `boom_batch_virtual_invoke`。完整接收者行、原表编号、已选择目标和明确的失败目标保持，没有按当前方法是否已有可执行代码裁剪分派表。

目录为只读 `MHVD64/1`，每行16字节，按声明 UID 排序。头部绑定实际 MHRM、MHVR、source epoch、namespace token 及完整类型／方法容量。运行时核对这些身份后按 UID 二分查找，再进入原有分派内核。叶入口有原生 unwind 信息，不虚构 Java 方法身份或 Java 堆栈帧。

带类型调用池升级为 `MIDP128/3`，增加一个目录指针。原静态、特殊和构造调用保留；虚调用使用真实 MHRO 记录、原 NMTH 行、MHVR kind5 查询、完整签名及真实接收者检查。记录的 Q32 是 source epoch，逻辑选择子由 MHVR 单独核对，不能混用两个字段。`L/I/J/F/D/V` 保留原始位和参数顺序；末尾 `MemberName` 只从真正的 Java 参数区去除。空接收者、类型不符、抽象目标等继续保留原错误。

接收者、参数、末尾 `MemberName` 和返回引用沿用既有 Scratch32 根协议。两种 owner 的使用期覆盖回调和结果处理，不增加持久管理根或 Java 字段。原接口、CallerSensitive 和尚未支持的声明仍按原边界拒绝。

## 两份独立登记

`MHIS128` 解析 ROM 和 `MHIP192/2` 缓存发布 ROM 各有自己的处理入口，必须同时把原 kind1／UID46747 绑定到 `boom_mhn_intrinsic_dispatch_virtual`。只改解析 ROM 会在后续 owner 发布时停止。本轮完整保留原五个其他处理行及 invokeBasic 数据，并以完整来源逆变换核对改动。

owner 继续采用 ABI2 和原有记录、锁、生命周期及根数组，只扩展两处 kind1 准入。原 UID46747 仍是有来源的原生声明，不伪造普通 Java Code 或 NMTH 可调用方法。

## 验证

| 检查 | 范围 |
| --- | --- |
| [来源测试](../tests/method_handle_virtual_dispatch_source.py) | 六组完整重放、15拒例；核对全部12,183个声明、原分派表、两份登记、owner 几何和完整来源逆变换 |
| [原生组件测试](../tests/method_handle_virtual_dispatch_native.py) | 41组、193次请求；实际生产 typed／owner 汇编，真实管理堆及两个回调 GC，四个 OS 线程共128次虚调用，并运行原静态／特殊调用回归 |
| 小组件夹具 | [夹具汇编](../tests/fixtures/mhn_virtual_dispatch.asm)提供受控目标和一个接收者表，复用实际分派内核；不据此主张12,183个原版声明均已执行 |
| 完整链接 | 466对象，替换四个、增加一个、保留461个；完整命名空间、63段根引用、原版Code资格和原运行时DLL保持 |
| 实际 PE | 全部五个新／替换对象加五个保留观察依赖，共十对象；完整字节、重定位、BSS、unwind 和命名重定位闭包通过；不宣称466对象均重新物化 |
| 无调试原版入口 | 自然退出70、无超时，Main110、System三个阶段完成，清理标志7、native error 0、退出持有monitor为0，完整原始报告严格核对通过 |

当前命名空间仍为 type112161、method537277、field195256、runtime106275。没有新增 Java 方法、隐藏类槽或根引用段；原可见帧84268条，PE导出65270项。

## 实际启动推进

独立只读硬件观察确认首个 kind20 已越过原 `DirectMethodHandle.makePreparedLambdaForm`／UID45852／PC330 的 `resolveOrFail`，移到 `MethodHandles.Lookup.ClassDefiner.defineClass`／UID47313／PC57。这次请求是新的936字节 `java/lang/invoke/LambdaForm$DMH`，并非此前已接通的678字节整数 getter 类。

已保存完整十个原始定义参数和原始 Class。其 SHA256 为 `987d8774229a3eff5f0d1e04496c3173a7ed8faf0fe1919e2ffbe76740bd5678`，包含 `invokeVirtual(Object,Object,Object)int` 与真实 ClassData 初始化器。实际参数为 offset0、length936、initialize1、flags10；lookup 和 ClassData 的类型均为原 LambdaForm4925。下一步是把这份新生成的调用包装类翻译并接入原定义流程。

观察只改变本项目自有进程的硬件调试寄存器，不写 Java 对象、Context 或代码。它与无调试运行分别记录。该推进尚未证明新包装类定义成功、真实原版虚目标执行、整数 getter 返回或 ObjectMethods 初始化完成。

完整游戏、世界创建、客户端画面、启动器完整启动闭环及游戏内多核／GPU／内存优化仍未完成。四线程结果验证调用正确性，不能当作游戏性能收益。

本地回执在忽略目录 `.boom/mhn-virtual-intrinsic-v758-a`：`source-tests-b`、`native-tests-e`、`fixture-e`、`source-d`、`machine-d`、`image-b`、`PE-b`、`run-b`、`frontier-c` 和 `next-frontier-c.json`。早期仅绑定一份登记的 `image-a`、`PE-a`、`run-a` 保留为历史。所有原版入口测试均不使用账号、JVM 回退或 Computer Use。
