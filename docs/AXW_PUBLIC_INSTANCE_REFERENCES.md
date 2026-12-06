# 原 axw 公开实例方法引用

本轮将原 `axw` 中十个兼容的公开实例方法引用接入507对象汇编镜像。原版入口越过旧CP430；只读硬件观察确认捕获真实DateTimeFormatter的实例引用工厂成功返回。新的第一停止点位于原 `kg.<clinit>()V` 的PC3、CP247，是无捕获的 `IntStream → DataResult` 静态方法引用。

完整原版启动、世界创建、客户端画面、启动器完整启动闭环和游戏内多核／GPU／内存优化仍未完成。当前仍运行服务器帮助入口，Main初始化／调用／返回为110，不能记作完整游戏启动。

## 原版调用与汇编后端

| 原CP | 句柄 | 原目标 | 捕获引用数 | 调用路径 |
| --- | --- | --- | --- | --- |
| 430 | REF5 | `java.time.format.DateTimeFormatter.format` | 1 | 原正常入口，先检查接收者 |
| 621 | REF5 | `com.mojang.authlib.GameProfile.getProperties` | 0 | 完整原虚／接口分派 |
| 680 | REF5 | `com.mojang.authlib.GameProfile.getId` | 0 | 完整原虚／接口分派 |
| 691 | REF5 | `com.mojang.authlib.GameProfile.getName` | 0 | 完整原虚／接口分派 |
| 793 | REF5 | `com.mojang.authlib.properties.Property.name` | 0 | 原正常入口，先检查接收者 |
| 799 | REF5 | `com.mojang.authlib.properties.Property.value` | 0 | 原正常入口，先检查接收者 |
| 980 | REF5 | `java.lang.Throwable.getMessage` | 1 | 完整原虚／接口分派 |
| 1052 | REF9 | `java.util.List.isEmpty` | 0 | 完整原虚／接口分派 |
| 1185 | REF5 | `com.mojang.datafixers.util.Pair.getFirst` | 0 | 完整原虚／接口分派 |
| 1187 | REF5 | `com.mojang.datafixers.util.Pair.getSecond` | 0 | 完整原虚／接口分派 |

新增正式工具 `normal-lambda-public-instance-assembly.py` 和 `normal-lambda-public-instance-runtime-source.py`。每个现场重放原Class、Code、PC、访问权限、loader／module和目标注解，再独立验证实际生成Class；不改写成静态或私有规则。

DateTimeFormatter和Property的原Class均带final标志，三个相应现场在检查接收者非空、有效堆引用及可赋值性后，调用已来源验证的原正常方法入口；不调用 `_body`，不触发目标所有者初始化。其他七个现场使用实际选择的原虚／接口调用过程，完整重放原调用约束和全部接收者表，不剪去未实现目标。final类约束和空接收者异常依据[JVMS类标志](https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-4.html#jvms-4.1)及[invokevirtual规则](https://docs.oracle.com/javase/specs/jvms/se21/html/jvms-6.html#jvms-6.5.invokevirtual)。

这里的final入口优化绑定原Class／Code摘要、声明标志和加载身份。未来类变换、目标替换或加载域变化必须重新验证并使旧优化失效；这不是模组兼容已经完成的证据。`List.isEmpty`仍是原抽象声明，未被当成可执行Java方法体。

三个生成方法均从实际Class读取PC，包括五字节invokeinterface和boolean返回指令。汇编入口及每次带Context的调用后同时检查kind和64位pending；清理保存首次完整Context32，保留原失败而不被Trace清理覆盖，仅完成本层depth恢复。boolean结果按最低位规范化。argv区、清理快照和Trace区分别核对边界，没有扩展未验证的捕获布局。

为提供真实调用入口，新增选择八个原Java方法和18个原编译器过程，其中两个为原虚调用过程；另重放两份完整原表和两份约束片段。没有新增原类状态或静态字段。十四个已履行诊断入口退休，两条未选择原虚目标保留为明确诊断，未伪装为Java实现。

## 验证范围

| 检查 | 结果 |
| --- | --- |
| Source | 六组／19拒例；完整原合同、生成Class、身份尾部、final资格或完整分派、全部汇编和失败bank重放；拒绝伪造UID、Code、PC、字段偏移、引用前缀、final标志、直接body、缺失分派Code和剪裁表 |
| 受控ASM | 976例，十个现场；真实生成COFF和根bank，捕获／参数顺序、分配身份、boolean低位、空接收者、堆拒绝、pending高位、首次Context32及清理平衡 |
| 开发JDK | 52例，十个现场；检查实际加载原host／owner Class摘要，比较生成SAM与原虚调用MethodHandle，覆盖正常值、null、错误转换、方法重写及重写抛异常 |
| 签名 | 17个当前来源／机器所有者、293条完整键；413次真实ASM规范化调用，没有新增签名键 |
| 输入 | 1,195份不同输入摘要通过，原输入的SHA1字段继续核对，无失效输入 |

受控ASM中的Java目标、普通分派、堆、类型和Trace服务是明确的测试替身；它验证生成机器控制流，不证明真实Java目标、分派内核、堆／GC或游戏完成。JDK仅作开发对照，使用本地人工GameProfile输入与受控重写类，可变输入分别创建，没有读取账号或令牌。夹具、JDK及Python不属于交付游戏运行时。

## 实际图与执行

| 项目 | 结果 |
| --- | --- |
| 图 | 507对象；替换60、增加3、保留444；225个当前元数据所有者均实际链接且唯一 |
| 改变对象 | 63，包含62组实际／规范COFF配对及一份被替换的只读常量池ROM |
| PE | 全部63个改变对象和三个保留观察依赖，共66个对象完成字节、命名重定位、BSS及unwind核对；未声称全部507对象重新物化 |
| 容量 | type112319／method537647／field195408／runtime rows106433 |
| 生成尾部 | 十个普通类、30个方法、两个引用字段；312个HCD槽及39个模板保持相同；普通追加类共192个 |
| 根 | 完整80段，选定70段／50,448格；新失败bank十格／80字节；FRAME1336字节 |
| 静态根／UFST | 29,433格／28,356行；原状态、字段及根索引保持相同 |
| 帧／分派 | 84,331条原／可见帧，StackWalker另增30条生成方法；原虚分派目录12,194项，比旧目录多两项 |
| 原入口 | 自然退出86，System123完成，Main110；cleanup7、native_error0、退出后持有monitor0 |

只读硬件观察确认原CP430工厂UID537618返回真实类型112309对象，payload8字节／引用前缀1，字段与原DateTimeFormatter类型6145引用相等，kind及pending均为零。该观察不证明十个工厂、SAM或原目标全部完成执行。

第一因果停点为原 `kg.<clinit>()V` UID490016、PC3、CP247、诊断行4645；kind45057、depth10、pending0。原Class／Code／CP／bootstrap与实际诊断字节相符。现有静态引用Source和后端已接受其合同：无捕获Function，SAM先把Object转换为IntStream，再调用原 `kg.a(IntStream)DataResult` UID490015。下一工厂尚未预留身份、编译或接线。

## 清理与继续工作

构建测试结束且项目进程空闲后，按当前依赖冻结删除清单，独立核对当前及最近构建保护范围，再逐文件删除十个无引用旧产物；实际回收约0.14 GiB，E盘剩余约116.33 GiB。逻辑文件大小包含硬链接，不能当成物理回收量。清理后507个实际对象、EXE／DLL及62组改变COFF配对摘要保持相同，源码、原版输入、存档和必要回执均保留。辅助Python、汇编器及测试进程继续无窗口并捕获日志。

继续选择真实原 `kg` 工厂与依赖，维护全部当前来源所有者，再运行原版入口。之后仍需完整世界测试、自研汇编Vulkan的原版渲染适配及自动着色器编译、只提供启动流程的启动器、游戏内多核／GPU／内存优化与测量。先完成完整原版，模组兼容保留加载器、变换链与优化失效边界。没有使用JVM／GraalVM运行时回退、Computer Use或OpenGL交付替代。

## 本地回执

所有路径位于忽略的 `.boom/axw-instance-reference-cohort-v776-a`。摘要核对实际文件，不把失败尝试当成通过结果。

| 回执 | 路径 | 字节数 | SHA256 |
| --- | --- | --- | --- |
| 批量来源 | `.boom/axw-instance-reference-cohort-v776-a/source-a/verification.json` | 833894 | `b6ec049e8ee066f1beee6158842622e42e8cdb860b7ba3cdd9493f51e7dbdf75` |
| Source测试 | `.boom/axw-instance-reference-cohort-v776-a/source-test-b/verification.json` | 20585 | `f2bb20ee980e8f0a476af4c59f0b68b51c8ec90b88dd3f5ffcf9c2133af14d50` |
| 受控ASM | `.boom/axw-instance-reference-cohort-v776-a/native-test-a/verification.json` | 120886 | `4fc2ccef9861b601b4e52492dfc95aa5f919d4cf00042c686b0f19bdd1c440d3` |
| 开发JDK | `.boom/axw-instance-reference-cohort-v776-a/jdk-test-a/verification.json` | 34385 | `e7c333fa07995b94dbb1c7916656bd0dfcc8ce3087d779cf3b36c801cf2737a3` |
| 完整链接 | `.boom/axw-instance-reference-cohort-v776-a/image-b/verification.json` | 77447779 | `ffba7f808083fd7b96583feb8197abd456daf9bc0ac8151072c6584388c49258` |
| 全部改变对象PE核对 | `.boom/axw-instance-reference-cohort-v776-a/PE-b/verification.json` | 77494419 | `12cd0e379dc2ac5810cb62330f667c0e2220e125e3bd3e5f1d3cccf99163e0d9` |
| 原版严格运行 | `.boom/axw-instance-reference-cohort-v776-a/run-b/strict-reports.json` | 19819 | `22e6035e84db8575687b499aee07b43c1cb5f24a16a5e399986b57e76aba37b5` |
| 实际工厂观察 | `.boom/axw-instance-reference-cohort-v776-a/factory-observation-a/verification.json` | 6153 | `1b81b9d141bbbece894b340cd6a5e5f8346b4e251bd87224c7488b6c7fa0dad2` |
| 下一原版停点 | `.boom/axw-instance-reference-cohort-v776-a/next-source-stop-a.json` | 9804 | `937172870e99b48a1f3598ca03b4a83d0e6ce20aad24ae4f44a85c5c1a6246c9` |
| 当前来源上下文 | `.boom/axw-instance-reference-cohort-v776-a/context-current/verification.json` | 24507 | `1898da944515b461d0be534cce768ba055e3bff444a85aadb7b2da2d3c76ef6e` |
| 清理后重核对 | `.boom/axw-instance-reference-cohort-v776-a/post-cleanup-actual507.json` | 236193 | `fee40bf2f5f7f409276af80e6d915cad0946bceafa782496c0fd46d3c8c856cb` |
