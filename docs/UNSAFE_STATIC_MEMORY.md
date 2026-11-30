# 来源绑定的静态 Unsafe 汇编访问

静态字段现在可以通过原 UFL2 cookie 访问已经选入的真实存储。游戏执行路径使用汇编；构建时的 Python 接口生成只读绑定目录，不承担游戏内存操作。实际原版探针已越过 `SimpleMethodHandle.BMH_SPECIES` 的静态引用写入，推进到反射构造器的 `MethodHandle.invokeExact` 调用。Main 类初始化、Main 方法体、客户端窗口和世界仍未完成。

## 真实存储与原字段身份

旧 UFMP Field64 中的静态标记2／引用静态标记3、FieldID 和零 instance-address callback 全部保留。独立 UFST128/1 目录只绑定已证明的 `boom_s<holder>_<slot>` 存储，不能靠清除 unbound 位或伪造实例回调获得地址。具体布局及构建接口见[来源目录](UNSAFE_STATIC_MEMORY_SOURCE.md)。

当前来源 f967 的目录有28,269条绑定：19,569个引用单元已经属于原普通静态根区，另有8,700个标量单元。其余63,882个原始静态字段没有已准入的存储，继续保持未绑定。来源 Class、原声明槽、Field64、存储符号和引用根索引逐行核对；所有28,269行和56,545条命名重定位另经完整 COFF 检查。

16段原根区、29,319个普通根单元和8,192个既有方法句柄根不变。标量不会被当作对象引用扫描。目录为1,357,040字节只读数据，不新增 Java 存储、Class、FieldID 或根。

## 汇编调用路径

现有26个 typed-memory façade 尾调用转向 `boom_unsafe_static_memory_external`。除唯一 EXTERN 名称及相应尾调用目标，原 façade 的机器字节、参数、栈、展开信息和重定位位置不变。实例字段、不属于该静态域的 cookie 和未绑定静态请求继续进入原 Unsafe 汇编服务。

静态服务核对原 UFMP、cookie、Field64 指针、声明 holder／slot、kind／width／access、目录行和真实存储。base 必须是声明类的规范 Class 镜像。引用存储必须精确等于原根区加 rootIndex*8；标量必须位于该根区之外。此路径不分配 Class，不调用 Java，也不代替调用者执行被表示类的初始化。

获准地址随后使用与原内存内核一致的类型、引用和内存序操作：plain／volatile load/store，以及 int、long、reference 的 CAS／compare-and-exchange。窄字段按原声明宽度访问，不把相邻填充当作字段容量。运行时不解释 Python 或 Java 字节码。

## 已完成的验证

真实小型原生夹具使用与原版镜像相同的生产服务对象、正常 ASM heap、真实 Class 镜像及已注册静态根。九种类型 `Z/B/C/S/I/J/F/D/L` 的36次 plain／volatile 请求、15次 int／long／reference 原子操作、旧实例与未绑定请求委托，以及 Class／Unsafe receiver 身份检查均通过。

静态引用是 referent 的唯一根时，实际回收两轮后仍保活；通过 ASM putNULL 撤根后，再次回收确实释放 referent。Unsafe receiver 和 Class base 由单独的 ASM 根保护，不把 native 栈临时变量计作根，也不由 Python 写对象字段来制造结果。

额外负例覆盖错误宽度、引用／标量混用、未对齐、foreign row、root count 和 readonly UFST。故意提供错误 root index 的只读目录时，引用 store 和直接地址查询均拒绝，根及存储不变。四个真实 OS 线程执行400次 CAS 增量，最终值400，Context32 保持不变；这证明该原子路径的并发行为，不是完整游戏的多核性能测量。合计12组原生测试通过，安装后的[长期测试命令](../tests/unsafe_static_memory_native.py)已完整复跑。目录的21项边界测试和2项 façade 源转换回归通过。actual／canonical 服务与 façade 的完整 COFF，以及夹具小 DLL 的完整 PE 比较通过。

## 实际原版运行

`578 image-machine-a` 含295个实际链接对象，保留当前原 Java 来源、元数据、DLL 和根图。该镜像已真正链接并执行；本次没有新增整镜像独立 PE 重链接验收。

无需账号的隔离 `Main --help` 探针在3.516秒后自然退出86，无超时。70个保护域及37,856条绑定成功，gate phase5；576字节入口报告、JMAP 和 native-memory-owner 严格资源检查全部通过，held monitors 为0、cleanup error 为0。

当前诊断为 row753，`boom_batch_call_12416_86_182`：原 `jdk/internal/reflect/DirectConstructorHandleAccessor.invokeImpl(Object[])Object`（MethodUID116673）在 PC40 调用 CP86 `MethodHandle.invokeExact()Object`。原 signature-polymorphic native 声明 UID46744 没有 Java Code；不能把它本身当作实际目标，也不能把已完成的 Static／Special dispatch 内核当作已接通该调用。

后续[MethodHandle 调用接线](METHOD_HANDLE_INVOCATION.md)已按真实 MethodType、LambdaForm 和 vmentry 完成已准备入口的执行支持。588实际探针已越过反射构造器的 invokeExact，推进到 Unsafe.allocateInstance 原生分配接口，清理继续全部通过。这些记录不代表构造器已经返回、完整 MethodHandle、Minecraft 帮助输出或游戏启动已经完成。GC 仍使用现有明确的静止回收边界；并发收集及游戏性能提升没有在本次变更中验收。
