# 原 axw 静态引用工厂批量集成

本轮将1.21.1原 `axw` 中剩余40个符合当前静态域的Lambda现场一次接入504对象汇编镜像，包括51个原Java方法和120个生成方法。原入口已越过CP416；只读硬件观察确认捕获真实DateTimeFormatter的工厂成功返回。下一停止点为同一原方法PC15的CP430，绑定 `DateTimeFormatter.format(TemporalAccessor)String` 的REF5实例引用。

完整原版启动、世界创建、客户端画面、启动器完整启动闭环和游戏内多核／GPU／内存优化仍未完成。此次运行仍是服务器帮助入口，Main初始化／调用／返回为110，不能计作完整游戏启动。

## 原始来源与接线

40个现场中36个沿用静态引用规则，四个沿用精确int捕获规则；共31个引用字段和五个int字段。选择器保留已有工厂，核对原Class／Code／PC、原目标访问及loader／module边界，再选择目标和依赖构造器。51个原方法对应142个原编译器过程，均从原缓存完整重放，没有重写业务逻辑。

本轮涉及五个原类状态：axw$c、authlib Property、DFU Function3、JOML Matrix4f和Vector4f。新增两个long静态字段；五个类各有一个失败oop根。Function3没有新增初始化Code或字段，补选其状态后142个原过程和完整汇编仍与此前相同。

另接入26个原虚调用现场、11份完整原表、37份分派／约束数据片段、10份字符串拼接数据和一份异常表。新原分派数据先进入主分派Source，再追加生成类接收者；原始行完整保留。

Function3的表42654原来由另一个已链接序列化数据对象拥有，旧表为空。本轮按真实所有者将其扩展为一行，目标是新Function3 SAM；没有将它重复放入主对象。完整投影曾因此拒绝不完整图；失败回执保留。补入原接口初始化状态后，重新链接与全部PE检查通过。

新增正式构建工具 `scripts/normal-lambda-indexed-dispatch-source.py`，先索引不可变表头，再沿用原完整行解析、继承资格、目标选择、完整片段替换及SAM覆盖检查。它优化构建工具查找，不是游戏运行时优化。原函数的完整Source逆变换保留；重复表头明确拒绝。

诊断只退休已由真实Code或原类状态接线履行的旧入口，保留原行号。原新方法内27个协议现场经原Class／Code／bootstrap重放，其中已提供工厂由真实对象满足；其余未实现协议和19个未选择虚目标形成26条明确失败记录。没有用诊断入口充当Java实现或删减接收者。

## 验证范围

| 检查 | 结果 |
| --- | --- |
| 批量Source | 六组、七项拒绝测试；重放全部合同、目标、调用者、生成Class、布局和完整汇编；保留此前float／引用Code与body证明相同 |
| 索引投影 | 四组、六项拒绝测试；与原投影比较完整文本、编辑、imports和结果；覆盖顺序变化、无关声明、缺失SAM、错误旧行、身份重叠、未准入继承默认方法及重复表头 |
| 受控ASM | 4,652例，覆盖全部40个工厂；真实生成对象与失败bank、参数／字段顺序、可空引用、int位宽和完整Context清理 |
| 开发JDK | 312例，核对实际加载的原host／owner Class摘要，以原host lookup定义生成类，比较原静态目标结果／异常和生成SAM；多参数SAM均实际调用 |
| 签名 | 17个当前所有者，292条ABI1键及一条ABI2消费者；413次真实汇编规范化调用；本批次没有新增完整签名键 |
| 输入 | 1,297份不同输入摘要均通过，原输入的SHA1字段继续核对，无失效引用 |

受控ASM的Java目标、类型、堆和Trace端是夹具，不能替代真实游戏目标或堆／GC验证。JDK仅为开发对照；可变输入在两次比较前分别创建，使用一个明确的原接口输入代理和人工GameProfile测试值，没有读取账号／会话。JDK、夹具和Python均不属于交付的游戏运行时。

## 实际镜像与运行

| 项目 | 当前结果 |
| --- | --- |
| 对象 | 504；替换61、增加5、保留438 |
| 改变对象 | 66：65组完整实际／规范COFF配对和一份只读常量池ROM |
| PE检查 | 全部66个改变对象及三个保留观察依赖，共69对象；完整字节、命名重定位、BSS及unwind；没有声称全部504对象重新物化 |
| 当前元数据所有者 | 222，全部位于实际图且唯一；中间投影与最终类／静态组合分开记录 |
| 容量 | type112309／method537617／field195406／runtime rows106423 |
| 根快照 | 完整79段，选定69段／50,438格，新增失败bank40格／320字节；FRAME1320字节 |
| 静态根／UFST | 29,433格原静态根，28,356行UFST；两个新long不注册为oop |
| 帧／分派目录 | 84,323条原／可见帧；生成StackWalker另加120条；分派目录12,192项，比旧目录多九项 |
| 动态定义前缀 | 312个HCD槽、39模板保持；普通生成类累计182 |
| 原版运行 | 自然退出86，System三阶段完成，Main110；清理标志7、native error0、持有monitor0 |

CP416的实际工厂返回类为生成DateTimeFormatter闭包，载荷8字节、一个oop前缀；字段与原参数引用相同，Context的kind及pending均为0。观察只修改自有进程硬件调试寄存器，没有写Java对象、Context或代码。其他39个工厂以及40个SAM／原目标在游戏运行中全部完成，仍未证明。

下一因果停止：原axw.a／UID184307／PC15／CP430／诊断行2439，随后经Main UID175260／PC130传播。旧静态域对REF5的拒绝继续保留；独立的现有公开实例Source已资格核对：原目标为DateTimeFormatter.format，UID60664、owner6145，参数TemporalAccessor，结果String。现有实例汇编器要求的原普通虚分派尚未选择，不能直接调用声明体代替虚分派。本轮没有预留下一身份、生成下一Class或声称其工厂执行成功。

## 清理与交付边界

按当前依赖冻结清单并独立审计后，删除84个无引用旧产物，实际回收约0.66 GiB；结束时E盘可用117.42 GiB。清理保护源码、原版输入、世界、必要回执及当前候选目录；随后重核对实际504对象、EXE、DLL和65组配对，散列相同。

所有Python、汇编、链接、JDK和观察进程隐藏运行并写日志。没有使用Computer Use、账号文件、GraalVM或JVM交付回退。当前图没有图形执行或世界创建证据，独立Vulkan／窗口测试不计入原版画面成功；启动器仍须仅通过启动流程自动完成准备、翻译、编译和着色器生成。

本地证据位于 `.boom/axw-static-reference-cohort-v775-a`：`source-a/verification.json`、`source-tests-b/verification.json`、`indexed-dispatch-tests-b/verification.json`、`native-tests-a/verification.json`、`jdk-tests-b/verification.json`、`original-code-c/verification.json`、`original-components-machine-b/verification.json`、`context-current/handoff.json`、`image-b/verification.json`、`PE-b/verification.json`、`run-b/strict-reports.json`、`factory-observation-a/verification.json`、`next-source-stop-a.json`、`next-instance-source-a.json` 和 `post-cleanup-actual504.json`。

EXE为816,690,688字节，SHA256 `2fa9238c86cf7f8685cdcb4cbc7201fa2b131b8b7d1c8f02bd4b056ecc898223`。PE回执 `18949faed8a4ca28d430d31c90e553ecce5bdedb76f840d7f35d6b23720c0b0e`，严格运行回执 `902f3200e7e55942d8e68e35a06738b076d1e1a71babce2da660359dec17f37c`，下一实例来源回执 `0be3f9504b68d8b4a1d221c42f9135f2ca446fcb3852c48cc7b73334af322ae3`。
