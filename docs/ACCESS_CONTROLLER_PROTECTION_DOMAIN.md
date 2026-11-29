# AccessController 的原生保护域查询

`scripts/access-controller-protection-domain-source.py` 从原 bootstrap `java/security/AccessController` 中定位唯一的 `getProtectionDomain(Class)` 声明，校验 Class 内容摘要、描述符、private static native 标志以及不存在 Code 属性。它生成标准 native 适配器，实际 Class 参数位于 `argv[0]`。游戏执行中的查询和锁操作均由汇编完成。

原 JDK 的 `AccessController.c` 将该方法直接交给 `JVM_GetProtectionDomain`。本适配器复用 [Class 保护域服务](CLASS_PROTECTION_DOMAIN_NATIVE.md) 及同一份 Access 域存储和共享锁，不另建权限表。普通类返回已发布的同一对象；primitive、void 和数组返回原生 null。查询不初始化被查询的类，未绑定应用类与非法状态仍明确失败。

`tests/access_controller_protection_domain_native.py` 使用显式指定的原 Class、共享服务候选及其证明、夹具对象和汇编运行时，在新的忽略目录中构建并实际调用 native 叶函数。17 项原生用例覆盖精确域身份、canonical 与 reverse 索引拒绝、已有 Context 保留、共享锁争用、四个 OS 线程及热查询零分配。服务对象与 Class 测试夹具复用；外层带 Trace 的 Java 调用适配器由该测试汇编，但不由夹具执行。

隔离 JDK 参考测试另外核对了10个非空 Class 输入：该私有静态 native 与 Class 的原生查询返回同一对象，primitive、void 和数组返回 null，被查询类未初始化。未执行 JDK 的空 Class 调用。汇编中的空参数防御不计作该参考测试的结果。

整理后的正式纯 API 对原 Class 的重放，与已验证的实际和独立汇编输入逐字节一致；正式测试保留原夹具和用例函数。集成时只替换原方法的未实现诊断尾部，保持原 Frame、访问标志、反射选择和诊断目录身份。新增的 native 能力另附清单，历史源码选择记录中的 native 未提供状态保持原貌。

后续实际原生镜像已执行这条适配器，越过保护域查询，进入日志初始化中的 MethodHandle 构造器路径。该次运行仍在未提供的 `MethodHandleNatives.init(MemberName,Object)` 处退出70，并保留一个监视器，严格清理检查失败；首个异常写点已单独捕获。70个保护域、37,856条绑定和 Main admission 仍已完成，但 Main 类初始化未完成、Main 方法体未调用，不能计作完整游戏启动。
