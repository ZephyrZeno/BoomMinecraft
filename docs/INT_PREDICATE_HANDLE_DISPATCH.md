# 整数谓词 Lambda 汇编后端

2026-12-07：本批已接入并实际运行包含 538 个对象的候选映像，越过此前的 `ASCII_DIGIT` 工厂停止点。完整原版、世界创建、客户端界面、启动器完整启动闭环及游戏内性能优化尚未完成。前一轮范围见[接口默认方法验证](INTERFACE_DEFAULT_JAVA_CODE.md)。

## 本次实现

新增独立的静态整数谓词规则：SAM 与实例化签名均为 `(I)Z`，实现目标为原始 `REF_invokeStatic` 方法。捕获值支持引用和 `int`，分别保留八字节和四字节宽度；不引入装箱或数值类型转换。

该规则覆盖当前来源清单中的 50 个调用点、57 个原始调用者，其中七个常量池条目由多个指令共享。保留每个调用者的原始 Code 摘要与 PC，核对引导参数、私有静态目标、加载器、模块和生成 Class 身份。新增 50 个普通生成类、150 个方法、两个引用字段和五个整数字段，已有类型及字段编号保持不变。

生成的汇编通过原始方法的正常入口调用目标，保留声明类初始化，不直接跳入方法体。参数取整数低 32 位，布尔返回值取低位；完整检查 Context 的错误种类和待处理异常，并在清理过程中保留首个错误。此规则尚不提供活动帧或并发 GC 支持。

首次完整链接发现 `IntPredicate` 的正常初始化状态尚未纳入。新增[初始化依赖来源检查](../scripts/normal-lambda-int-predicate-initialization-source.py)，从原始接口继承关系、默认方法和静态目标声明推导依赖，覆盖全部 50 个生成类所需的 10 个原始类。初始化生成类时需处理声明默认方法的父接口，依据 [Java 21 初始化规则](https://docs.oracle.com/javase/specs/jls/se21/html/jls-12.html#jls-12.4.1)。

原始 `IntPredicate` 没有 `<clinit>` 和静态字段。本次使用原有编译链选择其正常状态及失败根，没有新增或代替 Java 方法体；完整来源重放确认已有两段原始 Java 汇编逐字节不变。[依赖测试](../tests/normal_lambda_int_predicate_initialization_source.py)分别确认原缺项和补入后的完整依赖，并通过五项伪造、遗漏检查。物理对象和实际入口另行通过下述验收。

## 验证范围

| 检查 | 本次结果与范围 |
| --- | --- |
| 来源及生成 Class | 50 个类、完整共享调用者；17 项拒绝检查通过 |
| 原始调用绑定 | 50 个静态目标；12 项缺失入口、Code 或类初始化状态的拒绝检查通过 |
| 受控原生执行 | 10,106 项检查通过，覆盖整数参数、布尔返回、字段宽度、空引用捕获及异常清理 |
| 开发 JDK 对照 | ASCII 数字谓词的 272 项比较通过，核对原始宿主与生成 Class 摘要 |
| 元数据依赖 | 继承解析、成员目录、常量池及根登记通过来源检查，已接入本轮候选映像 |

受控原生检查使用真实生成汇编及明确声明的堆、目标方法和跟踪服务夹具，不能证明原始 Java 业务已经在完整映像中运行。JDK 对照只用于开发验证：辅助类加入本次测试的 `java.base` 模块视图，未修改已安装 JDK，也未接入交付运行时。

本批包含此前实际首次停止处 `CharPredicates.ASCII_DIGIT` 的静态谓词工厂，其原始目标为 `lambda$ASCII_DIGIT$18(I)Z`。当前实际入口已观察到工厂成功返回；数字谓词 SAM 尚未在该启动路径中被观察到执行，不能以组件测试或 JDK 对照代替这项证据。

## 实际入口验证

完整链接包含 538 个对象，替换 60 个、增加三个、保留 475 个；256 个有效元数据拥有者均对应实际链接对象。命名空间保持原有编号，现含 115,833 个类型、548,189 个方法和 196,397 个字段。

全部 63 个变更对象与三个额外保留依赖通过当前 PE 的完整比对，覆盖代码、数据、重定位、初始 BSS 和展开信息。19 项运行时投影与 38 项依赖按最终拥有者合成；实际选入一个原始无 `<clinit>` 接口状态，普通静态根为 34,114 个，总根段为 86 段，原始可见帧为 90,380 条。未将中间投影对象记作最终拥有者。

未调试的原版入口进程自然以 86 退出，没有超时。System 三阶段完成；Minecraft Main 的初始化、调用、返回标记为 `1/1/0`，清理标志为 7，原生错误和遗留监视器均为零。这仍是原版入口验证，完整游戏尚未启动。

独立硬件断点观察到原版启动路径上的数字谓词工厂返回：生成方法 UID 548151 返回类型 115820 的对象，捕获负载与引用字段均为零，Context 的错误种类和待处理异常均为零。观察只修改自建进程的调试寄存器，未写入游戏代码、Context 或 Java 数据。另一次 SAM 观察未命中，保留其未执行范围。

新的首次停止已由 PE 中的诊断数据和原始 Code 共同确认：`aya.<clinit>`，UID 184537，PC 0，CP 179，`invokedynamic accept:()Laya;`。原始 SAM 是 `(Layb;)Z`，目标是同接口的私有静态方法 `aya.a(Layb;)Z`，UID 184536。它需要引用参数到布尔结果的后端路径；当前整数谓词规则明确拒绝这一形状，尚未接入。

关键本地回执位于 `.boom/int-predicate-cohort-v783-a/`：`image-b/verification.json`、`PE-a/verification.json`、`run-a/strict-reports.json`、`capture-factory-a/verification.json`、`capture-sam-a/verification.json`、`next-source-stop-a.json` 和 `context-current/handoff.json`。

完成依赖审计后清理四个无输入引用的 EXE 导入库与导出中间文件，共 44,145,960 逻辑字节。保留源码、原版输入、存档、实际链接对象和必要回执。

## 实现与回执

成员目录汇编暴露了原格式化器的边界：它仅按 512 字符拆行，未覆盖一条 256 字符、含 50 项的声明触发 MASM `A2042` 的情况。新增[按操作数拆行的格式化器](../scripts/normal-lambda-member-data-operands-source.py)，将每行限制为 16 项；保留旧格式化器及完整恢复链。

[独立检查](../tests/normal_lambda_member_data_operands_source.py)确认实际目录的 125,024 个数值顺序和全部过程不变，覆盖短行、重复行、溢出及恢复偏移错误。六条声明被拆行；修正后的成员目录成对汇编通过，另外 35 对已完成对象保持原样并重新核对。相关回执为 `member-operand-tests-a`、`members-source-c` 和 `consumers-machine-preflight-b`。

- [来源规则](../scripts/normal-lambda-int-predicate-cohort-source.py)、[元数据适配](../scripts/normal-lambda-int-predicate-cohort-runtime-source.py)、[汇编后端](../scripts/normal-lambda-int-predicate-cohort-assembly.py)。
- [来源检查](../tests/normal_lambda_int_predicate_cohort_source.py)、[绑定拒绝检查](../tests/normal_lambda_int_predicate_binding_source.py)、[受控原生检查](../tests/normal_lambda_int_predicate_cohort_native.py)、[JDK 对照](../tests/normal_lambda_int_predicate_cohort_jdk.py)。
- 本地回执位于忽略目录 `.boom/int-predicate-cohort-v783-a/`，包括 `source-tests-a`、`binding-tests-a`、`native-tests-a`、`jdk-reference-b`、`inherited-tests-a`、`indexed-members-tests-a` 与 `CP-binding-tests-b`。失败尝试日志另行保留。

README 保持简短导航；后续实际映像与入口结果在本页补充，不能将本次组件范围记作完整原版启动或性能提升。
