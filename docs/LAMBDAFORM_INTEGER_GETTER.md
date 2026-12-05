# 原始整数返回 LambdaForm 隐藏类

本轮接通原版启动实际生成的 678 字节 `java/lang/invoke/LambdaForm$MH`，为其分配八个独立隐藏身份，翻译原始 `invoke(Object)int` 和 ClassData 初始化器，并接入完整的汇编运行时镜像。

465 对象链接、49 对象实际 PE 核对和无调试严格入口检查通过。独立的只读硬件观察确认第一个新隐藏类已经定义、初始化，真实 ClassData 已写入 `_D_0`，没有初始化失败对象。首次 kind20 已越过旧 `ClassDefiner.defineClass`／UID47313／PC57，移到原 `DirectMethodHandle.makePreparedLambdaForm`／UID45852／PC330 的 `MemberName.Factory.resolveOrFail` 调用。

原版 Main 仍为110，退出70；完整游戏、世界和客户端画面尚未启动。游戏运行中的整数 getter 成功返回仍未证明：另一次针对该返回位置的硬件观察没有命中，不能用组件测试或开发 JDK 对照替代这个结论。`ObjectMethods` 初始化及三个 record 基本方法的游戏内成功返回也仍未完成。

## 来源和翻译

- [来源与混合命名空间准入](../scripts/derived-lambdaform-leaf-source.py)重放完整原 Code、原字段映射、ClassData 方法来源和实际定义参数。
- [定义与初始化支持](../scripts/derived-lambdaform-leaf-support-source.py)复用既有 ClassData 发布器，单独限定四字节字段和无多态调用的整数返回域；旧支持规则及其输出保持。
- [Context 边界投影](../scripts/derived-lambdaform-leaf-context-source.py)保留原字节码位置和 GC 引用映射，增加已有异常保护和 trace 清理时的首次错误保留。

实际 Class 的 SHA256 为 `ac56d91adb47e94fed9bf079cf071d710f735f1d18f8dc93bf1bd5ebf510fca0`。原 getter 是 `aload_0 → checkcast Species_I → getfield argI0:I → ireturn`，PC 为0、1、4、7。字段来自原 `BoundMethodHandle$Species_I`，类4872、声明槽1、字段28429、偏移32，明确为四字节非引用字段。固定偏移规则要求原字段持有类为final；非final类的继承布局需要另行提供映射访问。编译器已有的整数发射路径生成真实 `mov eax,DWORD PTR [rax+32]`，返回值没有被登记为 GC 引用。

原 `<clinit>` 保留 self Class 常量、原 `MethodHandles.classData(Class)`／UID47111、LambdaForm 类型检查及最终静态字段写入。没有替换成空初始化器、伪造 ClassData 或绕过正常原方法入口。翻译器及构建工具在游戏进程之外运行；新增游戏 Code、定义支持和错误处理均为汇编。

getter 和初始化器的 FRAME 分别为328、312字节；新增的48字节尾部保存首次 Context32 错误。正常入口和辅助调用同时检查 kind 与 pending，trace 清理不能覆盖已存在的 kind、PC、UID、pending 或异常域。空参数、空引用和类型错误分别处理。原生回归另发现并修复了 Object 初始化返回非零状态却被包装层当作成功的问题。

## 完整镜像

保留全部200个旧隐藏类、138个普通生成类及其身份，新类型为112153至112160、方法为537261至537276、静态字段为195248至195255。命名空间容量更新为 type112161、method537277、field195256、runtime106275。隐藏定义库为208槽、26模板；保留的 HDCP6 内核没有重编译。

八个 getter 加入真实成员目录和调用目标目录，八个初始化器保持不作为普通反射方法暴露。16个方法全部进入 trace／StackWalker 元数据，原版可见帧仍为84268条。常量池 ROM 保留每个旧目录、条目和原始字节，再追加八份有来源的 Class 池。

新增一个16格的 ClassData／失败根引用段，实际 COFF 中的每格地址、顺序、可写性、初始零值和无元数据重定位均独立核对。提供者根由52段／50170格变为53段／50186格，完整根快照由62段变为63段、FRAME由1048变为1064字节。普通静态根29428格和 UFST28354行保持；没有为新隐藏静态字段虚授 Unsafe 存储权限。

19个运行时数据角色、成员与耦合目录、既有完整签名、原版归档、常量池、StackWalker 和根消费者同步更新。三处注册器的容量 EQU 会改变实际指令立即数，按新容量重新汇编；只主张旧完整过程文本保持，不主张这些指令字节不变。

最终图替换44对象、增加两个、保留419个，共465对象。45组当前实际／规范 COFF 和只读 ROM 完成核对，其中原始整数 Code 沿用已核对的同一对对象，修复后的定义支持另行重编译。PE 导出仍为65270项，154624字节汇编运行时 DLL 保持不变。49对象 PE 证据覆盖全部46个新／替换对象和三个保留观察依赖，另核对命名重定位闭包、BSS及 unwind。

## 验证范围

| 检查 | 实际结果与边界 |
| --- | --- |
| [来源检查](../tests/derived_lambdaform_leaf_source.py) | 六组重放、18拒例；覆盖真实字段、final持有类、完整命名空间、任意普通入口名、Code／GC映射、定义参数和完整汇编生成 |
| [原生组件](../tests/derived_lambdaform_leaf_native.py) | 360项；实际生成 Code 与定义支持，使用受控汇编伙伴，覆盖整数边界、邻接脏字节、错误顺序、首次异常、初始化状态和ClassData写入；没有真实管理堆或GC结论 |
| [开发 JDK](../tests/derived_lambdaform_leaf_jdk.py) | 30项；实际定义并执行同一份原 Class 字节，核对四个实际加载原Class摘要、独立隐藏身份、整数值、ClassData、NPE和CCE；不进入交付路径 |
| 无调试原版入口 | 自然退出70、kind20、诊断行0、无超时；Main110，System三个阶段完成，清理标志7、native error 0、退出持有monitor为0 |
| 只读定义观察 | 新类112153的Class状态为已初始化，真实Class镜像和LambdaForm ClassData均非空，失败根为0；不主张其余七个槽已定义 |
| 只读 getter 观察 | 本次未命中第一个getter的实际返回位置，游戏内整数返回仍未证明 |

观察只改变本项目自有进程的硬件调试寄存器，不写 Context、Java 对象或代码。观察执行与无调试严格运行分开记录。

主要回执保存在忽略目录 `.boom/lambdaform-int-getter-v757-a`：`source-tests-b`、`native-tests-d`、`jdk-tests-a`、`code-machine-c`、`runtime-machine-a`、`consumers-machine-a`、`image-a`、`PE-a`、`run-a`、`frontier-a`、`integer-getter-observation-a` 和 `next-frontier-b.json`。早期链接夹具、初始化状态回归及未完成的A分支保留为历史，不作为当前成功证据。

下一步继续处理 `resolveOrFail` 的实际拒绝原因。本轮没有图形、启动器界面或游戏性能结论；完整原版启动、汇编 Vulkan 客户端接线、启动器完整闭环及游戏内多核／GPU／内存优化仍需完成。
