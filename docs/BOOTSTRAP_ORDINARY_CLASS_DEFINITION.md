# 引导类的真实定义流程

隔离的原版入口验证中，汇编 VM 已把原始 `Proxy`、`Annotation` 和 `Retention` 从未定义状态提交为已定义状态，并发布真实的 E1 类目录记录。**生成类 `jdk.proxy1.$Proxy0` 仍未定义；生产执行图尚未更新，原版 Main、完整游戏和世界启动仍未完成。**

## 实现

[`class_define_bootstrap_class.asm.inc`](../native/providers/class_define_bootstrap_class.asm.inc) 新增普通引导类的可信定义、递归获取和原始 native 调用前的依赖获取三个汇编入口。它复用原有元数据验证、规范 Class 镜像、保护域读取及 reserve/commit/abort 事务。

新的 policy 5 只用于有完整原始来源的 `java.base` 普通类结构。原始方法、字段、ConstantValue、初始化器、实例布局、TYPE、实际 RTYP、JCLS 和成员目录均保留；它不授予 Java 方法执行或类初始化资格。原始 `defineClass1` 的可执行 policy 4 仍需单独资格，普通生成类的行仍为待完成的 policy 0。

获取流程先查询实际类目录；命中时验证当前规范 Class 身份，未命中时按原始父类和直接接口递归获取，再进入原有严格事务。递归深度以每次调用的参数限制为 128，源码生成阶段另行拒绝循环和缺失依赖。目录、保护域及定义状态均不预填。

[`bootstrap-original-class-source.py`](../scripts/bootstrap-original-class-source.py) 提供结构资格、字节书扩展、定义目录和归档索引更新。它复用原有完整成员验证器，按原始注解核对可信 CallerSensitive 事实；[`class-define-bootstrap-class-source.py`](../scripts/class-define-bootstrap-class-source.py) 对现用服务做完整逆变换检查，只给 native policy 4 路径添加依赖获取前置步骤。旧 Object、接口和事务过程保持原样。

`Proxy` 的 20 个原始方法、7 个静态字段及 1 个实例字段均保留。其实际实例布局为 8 字节、1 个引用槽。当前动态模块提供者通过完整逆变换核对到原始模块提供者，保留 `java.base` 的原有静态模块绑定路径。

## 目录与候选

在[普通生成类加载目录](NAMED_GENERATED_CLASS_LOADING.md)基础上加入原始 `Proxy` 和 `Retention` 字节，候选字节书增至 1,074 行。原有类字节偏移保持不变，定义目录排序造成的位置变化和匹配排序造成的位置变化分别更新到归档。注册、匹配、定义、归档和两份 Manifest 共享新来源 epoch。

正式候选保持 39 个元数据单元，另增加 1 个 VM 服务单元，共 40 个配对单元；本轮替换其中 4 个数据单元并新增该服务候选。生成代理类的 8 个方法及其可执行提供者闭包尚未安装，目录资格不代替这些执行依赖。

## 实际验证

15 项相关源码测试通过。正式候选的 5 个单元及隔离验证的 6 个单元均完成实际／对照配对汇编，完整非调试 COFF、符号和重定位一致。隔离图由原有实际图替换 6 个对象、增加 1 个测试报告对象组成，共 600 个对象。

隔离图使用原有命名空间的 1,073 行字节书，包含两个新增原始类，不安装普通生成类候选。原始游戏调用和返回值保留，在调用返回后使用独立 Context 运行 6 次获取；没有替代定义事务、Class 镜像、保护域或 Java 回调。

| 获取对象 | 实际结果 |
| --- | --- |
| Object、Serializable | 原本已提交，返回现有规范 Class |
| Proxy、Annotation、Retention | phase 0 → 2；原目录空项变为对应 CID + 1；返回当前规范 Class |
| 再次获取 Proxy | phase 2 保持不变，返回同一个 Class |

改变或增加的 7 个对象及保留的 JCLS 对象完成整对象 PE 字节、重定位、初始 BSS、权限和 unwind 校验；保留依赖的命名重定位闭包也已解析。源码和 PE 初始目录／定义状态均为零，表中的发布结果来自实际汇编 VM 执行。

原始启动 Context 的全部 32 字节保持不变：仍为 kind 20、UID 50646、PC 122，Main 三个阶段均为 0。原始线程、引用处理、监视器和资源报告检查通过，清理标志为 7、native error 为 0，错误返回时持有的监视器随后释放至 0。进程自然退出 70，不记作游戏启动成功。

所有辅助进程和验证程序无窗口运行，未进行账号、世界、桌面或图形测试。此处验证类定义正确性，尚未验证完整游戏的多核性能。

本地回执位于忽略目录 `.boom/bootstrap-class-definition-v828-a`：`parent-source-d` 为原始资格；`data-source-a`、`data-machine-a` 和 `kernel-machine-a` 为正式候选；`native-image-b`、`native-PE-a` 及 `native-run-a/verification.json` 为隔离图、PE 和执行验证。下一步继续完成生成代理类的可执行提供者与 policy 4 资格，再验证实际启动流程。
