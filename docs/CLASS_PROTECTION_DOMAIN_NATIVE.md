# Class 的原生保护域查询

`native/providers/class_protection_domain.asm.inc` 实现原 `Class.getProtectionDomain0()` 的私有 native 语义。primitive、void 和所有数组返回 null，包括以应用类为组件的数组；普通类与接口先通过 canonical Class 的反向索引校验，再经 ABI3 Access 的宿主映射和共享读锁返回已发布的域。应用类尚未绑定或状态非法时明确报 builtin7，不把缺失的域当作 Java null。

原 `Class.getProtectionDomain()` 的权限检查与 `Class.Holder.allPermDomain` 回退继续由原 Java 方法负责。原 `java.lang.Class` 的22个声明字段中没有 ProtectionDomain 字段；HotSpot 将它保存在 VM 管理的镜像槽中。本实现以已有 Access 表作为 VM 域存储，保持普通 Java payload 的正常字段布局。

`scripts/class-protection-domain-source.py` 从指定的原 bootstrap `java/lang/Class` 内容定位唯一的原声明，核对私有实例 native 标志、描述符和无 Code 属性。它生成原 native 适配器及独立汇编服务，复用实际 ABI3 Access 源中的校验、别名与共享锁函数，保留完整源逆变换。没有增加对象根、分配对象或初始化查询对象所代表的类。

两组实际／独立汇编对象的完整 COFF 比较已通过。`tests/class_protection_domain_native.py` 的17项原生测试使用真实汇编 Class load/typeid 服务及合成的 VM 元数据，覆盖 primitive／数组 null、普通类／接口的精确域身份、生成类继承、未绑定拒绝、canonical 与 reverse 索引拒绝、已有 Context32 保留、共享锁争用、四个 OS 线程和热查询零分配。隔离 JDK 参考另行核对了数组、多加载器与隐藏类语义。

长期文件整理后的纯 API 重放与已验证的两组机器输入逐字节一致，测试夹具与用例函数保持。`Class.getProtectionDomain0()` 自身的适配器尚未接入完整原生镜像；共享汇编服务已由 [AccessController 的静态查询适配器](ACCESS_CONTROLLER_PROTECTION_DOMAIN.md) 接入并实际执行。原 Class 公共 Java 包装、Holder 回退和完整游戏路径仍未验证。JDK 参考与原生夹具均不能计作完整游戏启动。
