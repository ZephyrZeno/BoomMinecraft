# MethodHandle 的实际调用接线

原版反射构造器的 `invokeExact()Object` 已接通汇编后端，继续执行既有 LambdaForm 的原 Java 字节码所生成的汇编。最新实际原版探针已越过该调用，停止在 `Unsafe.allocateInstance(Class)` 原生分配接口。Main 类初始化、Main 方法体、客户端窗口和世界仍未完成。

## 完整类型与普通 LambdaForm 入口

[汇编前端](../native/providers/method_handle_invoke_exact.asm.inc)先比较调用点与 MethodHandle.type 的完整参数／返回 Class 身份，保留加载器区别与 boolean／int 等精确差别，然后读取 form／vmentry。`invokeBasic` 单独使用 basic 类型比较，不能代替 `invokeExact` 的检查。当前上限为32个 raw 参数，包含首个 MethodHandle；普通 `invoke` 的适配及没有已准备 vmentry 的形式仍不在此实现范围内。

vmentry 是普通 MemberName／RMN。服务验证旧 owner 的 Record128、原 NMTH144 及 MHCT Row32，核对 basic 调用形状，经原 InitMap 完成类初始化，再以 `[MH,user arguments]` 调用原 raw Java 入口。它不把普通 RMN 送入只接收 intrinsic 记录的分派器，不另造 RMN、UID、缓存或持久根。

精确类型不符时，当前 B 内核分配正常 Class[]，调用原 MethodType.methodType（UID47337）及 Invokers.newWrongMethodTypeException（UID46271）入口，再经原 exception_set32 发布真正的 Throwable。参数、MethodType、临时数组和返回值按需要由既有 Scratch 根保护；所有 lease／临时根在错误和 pending 路径也释放。独立夹具验证了这套原调用签名与异常协议；原 Java 工厂方法体和异常消息的完整执行另行验收。详见[运行时契约](METHOD_HANDLE_INVOKE_RUNTIME.md)。

## 从调用点找到特殊签名分派

原编译器的 external-call ABI 保持为 `Context32 + QWORD argv`。来源工具生成只读 Site64／Pool160；exact／basic thunk 设置 R8／R9 后尾调前端，Static／Special thunk 设置完整 canonical BSGN 后尾调签名桥。[来源工具及边界](METHOD_HANDLE_SIGPOLY_CALL_SITES.md)保留原 CP、opcode、Class／Code、精确类型、epoch 和 namespace。

[签名查询](../native/kernels/mhn_intrinsic_owner_signature.asm.inc)在既有 MHIO owner 下查找已发布的完整 BSGN。它复用原 pool、signature、root-array 和 record 校验，调用者必须持有 lease。查询不创建缓存、RMN 或 Java 对象。命中后，[调用桥](../native/kernels/mhn_intrinsic_signature.asm.inc)进入原记录的 typed handler，并在返回／异常后释放 lease；找不到记录时明确失败。旧 owner 的全部代码、数据、重定位、符号及展开信息前缀保持一致。

原 Erased varargs native 声明 UID46744／46749 只保留来源身份，没有被当作普通可执行方法。此次实际接入两个 CP 符号：Class12416／CP86 的 invokeExact 和 Class4904／CP229 的 linkToSpecial。生产后端依据类型与声明规则工作，没有为 DefaultFlowMessageFactory 构造器写专用替代实现。

## 实际来源与执行

自有只读观察确认了停止处的正常 DirectMethodHandle$Constructor、`type=()Object`、普通 REF8／REF7 共享 RMN，以及 compiled LF 的普通 REF6 vmentry：原 Holder.newInvokeSpecial，UID45996。该20字节原 Java Code 已选入真实汇编入口；原路径包含 allocateInstance、constructorMethod 及 CP229 的 linkToSpecial。观察仅读取受限的正常对象图，没有改写 guest、Context 或指令。

`588 image-a` 与后续只替换 WMT 后端的 `image-b` 均已真正链接和运行，包含300个对象。原来源 f967、Frame、16段根区、29,319个普通根及8,192个旧方法句柄根不变。原剩余诊断对象仅删除两个被取代的19字节叶函数和四条实际 COFF 重定位；全部原 Row48 数据、字符串及其他代码保留。同 section 的内部跳转按来源和新地址逐个核对，两个无引用的私有 row-label 被 MASM 省略，数据行本身没有删除。

组件的完整 actual／canonical COFF、夹具小 DLL 的完整 PE 及诊断对象的独立物理检查通过。本轮没有把新整镜像计作独立 PE 重链接验收。

实际 B 探针无需账号，约3.5秒后自然退出86，无超时。70个保护域、37,856条绑定和 gate phase5 均通过；严格 JMAP／native-memory-owner 检查、监视器归零及 cleanup error=0 均通过。最新诊断 row50687 对应原 `jdk/internal/misc/Unsafe.allocateInstance`（UID113266），声明没有 Java Code。

目录中该 native 的 first-binding caller 只说明原先的来源发现位置，不能当作本次实际调用栈。此前观察与原 Code 给出 LF45996 → allocateInstance45863 的静态路径；本次运行记录直接证明的是旧 invokeExact 停止点已被越过及新的 native UID。没有据此声称构造器已经返回。

## 验证范围

- 调用点来源工具21项测试通过，覆盖真实 Classfile 小夹具、原声明／注解、类型身份、指令所属 Code 及不可用输入。
- 签名查询／调用桥11组原生测试通过，覆盖既有 key、无匹配、epoch／namespace、pending、关闭／lease 和四个 OS 线程。
- A 前端9组、82次原生调用通过，覆盖普通 LF／RMN、精确引用与 Z/I 差别、basic、错误顺序、真实 GC、pending 和四线程。
- B 异常路径12组、13次前端调用通过，覆盖正常 Class[]／MethodType／Throwable、两个工厂中的真实 GC、source-site 引用根、失败／OOM 和 finally 清理。

原工厂的完整 Java 消息语义、更多调用点及未准备的 LambdaForm 仍需继续验证。这些组件用例和服务器探针均不计作完整 Minecraft 启动；游戏性能提升需要完整启动后测量。

## 后续原版运行

接入[Unsafe.allocateInstance](UNSAFE_ALLOCATE_INSTANCE.md)后的593镜像包含303个对象。实际运行自然退出70，held monitors=1、cleanup error=170，严格资源验证失败。自有子进程只读捕获确认原 Invokers.invokeBasicMethod（UID46258）在PC59抛出 InternalError，其原因链为 invokeBasic()Object/invokeVirtual 的 NoSuchMethodException 和 method resolution failed。这表明尚需补齐 invokeBasic 特殊签名成员的解析与 VMInfo；已有 mode2 调用前端不等于该成员解析已经实现。该失败不能证明原版分配接口或目标构造器已经返回，完整 Main 与游戏仍未启动。

598镜像已接入[invokeBasic 的成员解析、VMInfo 与调用适配](METHOD_HANDLE_INVOKE_BASIC.md)。实际首次 kind20 已到 DirectMethodHandle.makePreparedLambdaForm 的 Special 非void域；完整 Main 初始化与严格资源清理仍失败。前端组件测试、方法句柄元数据解析和真实原版启动继续分别记录。

606镜像的[普通 Special 调用](METHOD_HANDLE_SPECIAL_DISPATCH.md)实际接入后自然退出86，held monitors=0、cleanup error=0，严格资源检查通过；当前原生停点为 ClassLoader.defineClass0，完整 Main 和游戏仍未启动。
