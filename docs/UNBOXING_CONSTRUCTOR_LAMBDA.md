# Exact unboxing in original constructor Lambdas

自研字节码到汇编后端已补入构造器方法引用的精确拆箱路径，按原 `axw.d` 的完整
三个现场生成三个零捕获类、九个方法与一个三单元失败根模块。
本文记录构建和受控组件验证。后续[完整汇编镜像接线](RECORD_BUILDER_LAMBDA_INTEGRATION.md)
已将该组件接入454对象镜像并完成实际入口复测，越过父图的原CP1288。
当前停在RecordCodecBuilder.of／CP33／row132624，Main仍110，完整原版、世界和客户端
均未启动成功；组件测试范围与实际游戏运行范围分别保留。

| 原现场 | 保留的原始行为 |
| --- | --- |
| axw／UID184383／CP1288／BCI12 | Function 调用原静态 UID184385，AxisAngle4f → Float |
| axw／UID184383／CP1298／BCI31 | Function 调用原静态 UID184384，AxisAngle4f → Vector3f |
| axw／UID184383／CP1307／BCI43 | BiFunction 将 Float 精确拆箱为 float，再调用原 AxisAngle4f(float,Vector3fc) 构造器 UID511325 |

选择器补入四个原方法184384、184385、511324、511325，共11个编译器汇编过程。
其中511324是真实委托构造器；原 Float.floatValue／UID41894 的 Code 已在父来源中选择。
本轮原 Code 增量没有新增类状态、静态字段、native 实现、字符串拼接或异常表，
增加三个原分派现场、三个完整表和六份只读分派数据片段。
这些分派数据和原帧的完整镜像组合由后续接线阶段单独验证，不能因Code生成成功而推定可执行。

新来源接口 `scripts/normal-lambda-unboxing-constructor-source.py` 对照原 Class、Code、
CP、标准 metafactory、模块、加载器、普通目标注解和公开构造器身份。
原静态／公开实例等初始化器规则保持原结果；新增分支要求零捕获、引用 SAM 参数、
引用结果，以及原声明所需的精确包装类。规则列出Boolean、Byte、Character、Short、
Integer、Long、Float、Double，不做基本类型拓宽或其他数值适配；当前完整验证实例为Float。

生成 SAM 字节码保留 `new`、`dup`、原参数加载／checkcast、原包装类的
`invokevirtual` 拆箱、目标构造器 `invokespecial` 和新分配对象的 `areturn`。
原业务方法和 JOML／JDK Code 没有被替代。
`normal-lambda-unboxing-constructor-runtime-source.py` 从实际指令独立校验该顺序，
通过局部回调复用记录、十九角色元数据和成员表生产者；原模块全局状态保持。

`normal-lambda-unboxing-constructor-assembly.py` 从这些实际指令生成汇编。
新的构造分支使用480字节Frame和352..479的16个独立操作数单元，调用argv位于
64..191；分配对象的dup值跨拆箱和构造调用保持，构造器的void返回寄存器不作为结果。
拆箱读取真实原包装方法，float的低32位保持、Value64高位清零；引用参数按原顺序传递。
原分配类真实初始化资格和构造器 Code 分别检查，原AxisAngle4f类状态已由父图提供。
所有新增Context调用边界同时传播kind和64位pending，清理沿用已验证的首错保留规则。
旧两个静态适配继续使用既有后端和Frame，不被重新分类。

十九个运行时角色和五个成员／词法元数据角色已按提议命名空间重建，并与三个Code／根
角色共同完成27组实际／规范汇编、54次实际汇编和完整COFF比较。六条NMTH与六条MHCT
记录、九个真实声明保留原构造器槽位。此处验证候选对象，尚不构成完整游戏链接或执行。

五组来源检查、14个拒例覆盖完整原方法的三个现场、旧规则结果、独立Class语义、
原构造器／Code／访问改变、错误句柄、拓宽、拆箱方法身份／访问、初始化、错误返回来源、
实际调用opcode和记录的Code摘要。完整代码模块与失败根模块重放一致。

59项原生夹具直接链接实际生成代码和根对象，使用明确的汇编堆／类型／trace／原方法
测试替身。检查十种浮点位模式及非零Value64高位，包括正负零、无穷、非正规值、NaN、
最大有限值；核对拆箱结果、第二个引用参数、分配对象返回、空拆箱先于构造器，以及
Context／深度恢复和每个SAM辅助调用的错误传播。此处不执行原Java被调方法或真实GC。

另有13项开发JDK对照加载实际CP1307生成Class，用原JOML构造器逐字段比较上述位模式，
并验证新分配、null及错误类型。classpath只含JOML及隔离夹具，不含Minecraft类。
由于该构造器公开，对照使用夹具的默认包lookup，仅验证构造字节码，不将其记作原axw
lookup权限或完整游戏证明；它不接入交付运行时。两个原静态私有目标的权限由来源规则
和后续实际游戏图验证负责。

提议类为112106..112108、方法537120..537128，提议容量为type112109、method537129、
field195169、runtimeRows106223；无捕获字段。它们与父图200个隐藏类槽位／25个模板及
所有旧普通类独立。三单元失败根必须经物理资格和完整消费者登记，才允许在游戏图中使用。

本地构建与验证回执保存在忽略目录 `.boom/axw-record-builder-lambdas-v751-a`：

| 回执 | 范围 |
| --- | --- |
| `cohort-source-a.json`、`original-code-a/verification.json` | 完整原方法现场与四个原Code的真实依赖选择 |
| `source-a/verification.json`、`source-tests-a/verification.json` | 三个真实生成类、原契约、字节码及来源拒例 |
| `code-machine-a/verification.json` | 原Code、九个生成方法及物理三单元根的实际／规范汇编 |
| `native-tests-a/verification.json`、`jdk-tests-a/verification.json` | 两类验证，各自保留实际范围 |
| `runtime-source-a`、`runtime-machine-a`、`members-source-a`、`members-machine-a` | 原成员和十九角色元数据的候选投影／汇编 |
| `component-state-a.json` | 提议组件与实际父游戏图分离的状态 |

原分派数据、帧目录、签名、常量池、归档和完整根消费者的同代组合已由后续阶段完成。
实际运行和下一停点以[完整镜像接线文档](RECORD_BUILDER_LAMBDA_INTEGRATION.md)为准；
本目录的组件状态回执继续保留其历史验证范围，不重标为完整游戏运行证明。
原版客户端到汇编Vulkan、启动器完整自动启动流程和游戏内多核／GPU／内存优化继续
保持未完成。本轮没有执行账号或世界测试，没有使用Computer Use。
