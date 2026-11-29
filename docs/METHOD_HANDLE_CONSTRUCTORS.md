# 构造器 MemberName 的汇编实现

`MethodHandleNatives.init(MemberName,Object)` 现支持原 `java.lang.reflect.Constructor` 输入。实现从 canonical Class 镜像和原声明槽查找构造器，复用67,407条原 RTCN 目录，以原 Class 的方法范围推导 MethodID。输入中的构造器修饰符缓存不作为权限或方法身份的依据，private 构造器也不会被该初始化接口错误地过滤。

`scripts/method-handle-constructor-init-source.py` 提供原来源投影、只读 ROM 和运行时源生成；游戏执行部分位于 `native/providers/mhn_constructor_init.asm.inc` 与 `native/kernels/mhn_constructor_owner.asm.inc`。VMInfo 扩展在共享的 `mhn_static_method_resolve.asm.inc` 中完成，不新增 Java 对象字段或根银行。

构建时先生成原字段／静态方法调用表，再调用 `constructor_routing_assembly`，传入原 native Frame 与 Class Code0 的联合声明、原登记模型和已验证调用表源。它核对全部13行的方法身份、Frame 与 UTF16 名字／描述符，只修改 init 行的支持位和回调，并添加显式 EXTERN；其他行、代码、字符串与登记单元保持。生成结果已与实际链接的调用表源逐字节重放一致，完整逆变换保留。运行时仍由原 `registerNatives` 初始化同一组绑定单元。

原生初始化只发布 `clazz`、`method` 和 `flags`。flags 使用原方法认可的修饰符、`IS_CONSTRUCTOR`、REF7及原 CallerSensitive 注解事实；目标 Class 不因查询而初始化。`name`、`type`、`resolution` 保持原 Java 字段，随后由原 `MemberName(Constructor)` 方法填入名字和符号类型。空 MemberName 与空 target 的原 `InternalError` 顺序及消息也保留。

## 方法身份与根

新的构造器 interner 复用原4,096个 Record128及8,192个强根槽，保持原静态 REF6 入口和关闭协议。每个 LIVE 记录仍以正常、零 Java 字段的 `ResolvedMethodName` 对象及 canonical holder Class 镜像为两个根。

| 记录的原生 flags | Record128 的 Q40 | 认可来源 |
| --- | --- | --- |
| REF6／IS_METHOD | NormalMethodRow144 指针 | 原普通静态方法目录 |
| REF7／IS_CONSTRUCTOR | RTCN Row80 指针 | 原构造器目录及 Class 的声明槽 |

新入口明确核对 Row80 所属的目录、行对齐、holder、槽、MethodID、修饰符和 source epoch。旧 REF6 interner 仍拒绝把构造器行当成普通方法行。Class 初始化回调在新 RMN 分配前完成；分配后至强根提交之间不调用 Java。锁内只发布原生状态和根，不执行 Java 或分配。

42个签名类型缺口仍被记录。native init 本身不解析这些签名，完成元数据初始化并不代表该构造器可被调用，也不取消后续类型解析和已选入口的要求。

## REF7／REF8 的 VMInfo

共享方法服务的 VMInfo 操作现可读取构造器句柄。输入 MemberName 可以是 REF7 或由原 Java `asConstructor` 转成的 REF8；对应原生记录必须保持完整的 canonical REF7 flags，其余每一位均须相同。原生记录中的 REF8 或修饰符不匹配会在分配前拒绝。该改动不启用构造器的符号 resolve。

查询复用原 VMInfo 分配路径：先创建新的正常 `Object[2]`，以 PREPARING 根保存数组，再初始化 Long、分配新的 Long 并写入非虚索引 `-2`。第二个元素为同一输入 MemberName；每次查询均产生新数组和新 Long。成功与异常路径都释放临时根和 owner 租约，已有 pending Context 和 opaque VMplan 保持。

## 验证与实际启动边界

`tests/method_handle_constructor_native.py` 的17组原生用例覆盖正常对象、构造器副本共享 RMN、private 和签名缺口的元数据、非法槽及 target、已有异常、两个空参数的精确错误顺序、RMN 初始化失败、旧入口拒绝、4个 OS 线程的发布争用、关闭及真实堆耗尽。VMInfo 的8组原生用例另验证 REF7／REF8、fresh 结果、canonical flags 拒绝、已有 Context、冷 Long 回调期间的数组根、初始化失败后的清理，以及4个 OS 线程的32次独立结果。测试的 Java 初始化回调和字段构造器是明确的汇编夹具；没有把它们当作原 Java 方法执行。

独立 JDK 参考核对了5种构造器、3种空参数组合和空 VMInfo，确认 REF7→REF8、共享 RMN、fresh VMInfo 与目标 Class 不初始化的语义。实际及独立 COFF、完整源逆和只读元数据保持也已核对。以上并发检查证明相应协议的正确性，游戏性能仍待完整启动后测量。

构造器接口和 VMInfo 均已接入实际原生镜像。70个保护域与37,856条绑定继续完成，Gate 进入 MAIN；Main 类初始化及方法体尚未完成。构造器接口接入后的一次硬件观察，首个 kind20 写点已从未实现的 native 回调变为原汇编 `boom_exception_init_failure`：它在 EXVM 未绑定时保留真实 `InternalError` 作为 Class 失败原因并转为 kind20。该次原 Context 位于 `DirectMethodHandle.makePreparedLambdaForm` 的 PC345，真实栈中仍有 Log4j 类初始化。

加入 VMInfo 后的新镜像又经过一次有界、只读的观察。首个 NoSuchMethodError 处，实际 R13 与 MHRM512 相同，R14 为正常 MemberName4939；其名字、MethodType4978及每个 Class 的反向索引／canonical 根均实际匹配，签名为 `linkToStatic(Object,Object,MemberName)Object`。随后最终 InternalError 的真实 cause 消息指向另一签名：`linkToSpecial(Object,MemberName)void`。后者由实际错误字符串确认，未声称抓到了它的 MethodType 镜像。不能把首个被捕获的异常当作最终唯一原因。

这两个签名均属于 VM 的签名多态链接入口。原 Class 中的 `([Object])Object` native 声明不能充当具体签名的方法；后续后端须以独立的 intrinsic 身份、规范化签名及真实汇编派发实现它们，保留原普通方法目录和来源边界。

[汇编 BasicSignature 规范化组件](METHOD_HANDLE_BASIC_SIGNATURE.md) 已独立完成并通过原生验证，供下一步通用后端复用；它尚未接入 resolver、缓存或调用桥，不改变上述实际启动结果。

当前仍退出70，持有一个监视器，严格清理检查返回170。MethodHandle 的签名多态链接、完整 callable handle、Main 帮助输出、客户端窗口和世界启动仍未完成；不能把这组元数据接口记作完整游戏启动。
