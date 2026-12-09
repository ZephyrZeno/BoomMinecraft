# Order 注解代理类接入

## 已完成

原版实际生成的 `jdk.proxy2.$Proxy3`（2784 字节）已通过自研字节码后端翻译。它实现 Log4j 的 `Order` 注解接口，8 个方法的全部 337 字节 Code、原始 PC、CP 和 17 个异常处理范围均核对；包含 `value()I`，没有替换成手写注解结果。

该类按普通命名 Class 接入实际应用加载器 2、动态 Module 66 和原始 NULL ProtectionDomain 请求。原有三个代理、隐藏 Code 与加载器边界保留，没有占用新的隐藏类 slot 或 template，也未授予完整执行闭包的 policy4。

新增普通生成类的 PE 导出预算规则：完整 Code 继续参与链接及方法表，只增加明确需要的观察器导出，不为每个方法增加 PE 导出。现有导出全部保留，6 项新增检查覆盖完整身份尾段、隐藏身份混用、缺失／重复符号及导出上限；219 项便携测试和 3 项查询 cohort 测试通过。

665 对象镜像完成链接；78 个变更对象（65 个替换、13 个新增）完成完整 COFF／PE 物化核对及命名重定位闭包，其余 587 个对象保留。五个 Class 查询目录均有 116108 行，103 个根区间经过实际镜像核验。未把全部对象说成本轮重新物化。

## 实际原版执行

原版路径已实际完成第四个代理的定义和初始化：ClassID 116107，定义 phase 2、clinit 2。四个代理的观察器均保持原始 Context，不调用定义／初始化助手；资源清理标志为 7、native error 为 0。

新的实际镜像也重新观察到隐藏 ClassID 116099／template 48／slot 384 的定义、初始化、ClassData 与静态根一致，并进入其 UID 548934 的翻译汇编方法体。入口证据不等于完整 MethodHandle 返回链或性能验收。

停点已越过此前的 `JavaLangAccess.defineClass` 代理请求，外层 Context 为 `org.apache.logging.log4j.core.util.Closer.close(Ljava/lang/AutoCloseable;)Z` 的 UID 508533、PC 7，触发来源诊断 `0xB001`。只读观测实际诊断 Row48，确认真正缺失的是 `java.lang.Class.getSimpleBinaryName0()Ljava/lang/String;` 原生入口 UID 41402；外层 UID／PC 不等于缺失目标，亦未据此误判为字符串或整个 `Closer.close` 缺口。

本次自然退出码为 86，System 为 `111`、Main 为 `000`。当前仍是带 `--help` 参数的隔离专用服务器开发入口，连该入口的完整输出尚未完成，不是客户端或完整游戏启动。下一步实现上述 Class 原生查询的完整来源与元数据语义。

## 仍未完成

完整原版启动、世界创建、Vulkan 游戏渲染及游戏内多核／GPU／内存优化均未完成。原始时区数据的自动准备仍待补齐；当前隔离镜像仍出现 `tzdb.dat` 缺失报告。未使用 JVM／GraalVM 回退、账号、Computer Use 或现有世界，辅助进程均隐藏启动。

上阶段见[三调用变体与原版停点推进](REFERENCE_FORK_JOIN.md)。本机原始输入、汇编、镜像、日志和验证回执位于忽略目录 `.boom/order-proxy-v849-a/`；仅清理已核对无引用的本轮中间产物。

后续 Class 原生查询的完整属性来源、汇编实现及真实返回见 [Class 原生名称查询](SIMPLE_BINARY_NAME.md)。
