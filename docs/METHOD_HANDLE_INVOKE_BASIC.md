# invokeBasic 汇编成员解析与调用

`MethodHandle.invokeBasic` 的特殊签名成员解析、正常 ResolvedMethodName、VMInfo 和调用适配器已由汇编实现。原声明 UID46746 只保留来源身份，不作为普通 Java 方法体或 erased native 执行入口。新的原版镜像已运行到更深的 LambdaForm 准备路径，完整 Main 初始化仍未完成。

## 来源与签名

原声明来自 bootstrap `java.base` 的 MethodHandle（Class4941），access0x190，包含 IntrinsicCandidate 和 PolymorphicSignature 注解，没有 Java Code。按锁定来源，解析输入为 REF5，规范成员为非 static 的 synthetic/final/native 方法，modifiers0x1110、flags0x07011110、REF7，VM index 为 -2。

MemberName.type 只包含用户参数，不包含隐式 MethodHandle 接收者，也没有尾部 MemberName。真实调用的 QWORD argv 则以 MethodHandle 接收者开头。这与 linkToStatic／linkToSpecial 的尾部 MemberName 规则分别处理。

新的 BSGN ABI2 只用于 kind6。零用户参数的键为64字节；引用擦除为 Object，subword 基本类型规范化为 I，J/F/D 和返回 V 保留。调用前端支持最多31个用户参数、32个原始 argv 槽；JVM 参数槽计算另外包含一个隐式接收者。旧五类 BSGN ABI1 的规则不变。[来源工具](METHOD_HANDLE_INVOKE_BASIC_SOURCE.md)保留原 Class、声明、类型命名空间与来源边界。

## 运行时接入

MHIO192／Record1152 以显式 ABI2 扩展同一 native bank 和已有 managed RootArray，增加 kind6。普通 Record128 的 owner、8,192个旧方法句柄根和原16段根区不变。旧 ABI1 的源码与工具继续保留。

只读 MHIP 池保留原五条 handler 行及其地址绑定，追加真实 kind6 dispatcher；MHBI128 绑定同一 MHRM、owner、BSPC 和原调用前端。没有新增 Java UID、NMTH 方法行、Class、LOUT 或 TraceRow。原五条 handler 的执行实现没有替换。

新的分类器位于普通 virtual resolver 前，只接管规范 MethodHandle holder 的 invokeBasic 请求，其余请求继续经原 virtual／intrinsic 路径处理。访问检查、加载器与来源约束保留。正常 REF5／REF7 视图共享同一真实 RMN；两种视图的 VMInfo 都返回 fresh Object[2] 和 fresh Long(-2)，数组第二项是输入 MemberName 本身。

输入 MemberName／caller 在可能触发初始化回调前进入既有 Scratch 根；VMInfo 的数组和输入成员跨 Long 初始化也受保护。异常对象与消息使用正常堆和原异常协议。kind6 dispatcher 生成仅含 native TypeID 的临时 Site64，以 mode2 调用已有普通 LambdaForm 前端，沿真实 LF.vmentry／RMN／原 raw Java 入口执行。[纯渲染接口](../scripts/method-handle-invoke-basic-runtime-source.py)不运行游戏，也不制造成员或方法体。

原 native 注册表只改变 resolve／getMemberVMInfo 的两个 handler 地址，状态、UID、TraceRow 及其余行不变。机器检查确认所有原代码、数据、BSS、符号辅助记录和展开字节相同，只有两条只读 ADDR64 重定位的目标改变。

## 验证范围

来源工具21项测试通过。运行时22组、44次服务请求及4次纯签名调用覆盖无参解析、基本类型投影、引用擦除共享 RMN、两种合法视图、fresh VMInfo、旧 Static／Special ABI1 执行、正常 MH／MT／LF 到已有前端的协议、31／32参数边界、pending、四个 OS 线程、初始化与错误构造回调中的真实 GC，以及完整根／lease／heap 关闭。

夹具的 raw Java 入口、初始化及异常构造回调是受控汇编。它们验证正常对象与原调用协议，不代表所有原 Java LambdaForm、异常消息或游戏调用点均已执行。原版场景和游戏性能另行验收。

组件的完整 actual／canonical COFF、夹具 DLL 的完整 PE，以及安装后的完整源码重放分别核对。新整镜像没有计作独立 PE 重链接验收。

## 实际原版停止点

598镜像包含304个对象，保留原来源 f967、Frame、16段根区、29,319个普通根和已有 native capability。实际入口运行自然退出70，未超时；70个保护域与37,856条绑定均发布，gate phase5 通过。Main 类初始化和方法体仍未完成，held monitors=1、cleanup error=170，严格资源检查失败。

自有子进程只读观察得到新的首个 kind20：原 Class4899 的 `DirectMethodHandle.makePreparedLambdaForm`（UID45852）PC330，调用深度54。实际写入位于旧 intrinsic resolver 的 `mhsi_service` unsupported 路径，不再是前轮 UID46258 的 InternalError 抛出处。

按实际函数展开范围绑定的原512字节栈，当前请求为 kind3／原声明46749，用户类型向量为 Object、Object、Object、MemberName，返回 Object。现有 Special 执行域只支持返回 V 的构造器路径，仍需扩展普通方法的 Special 调用。该次观察没有解码出有效 Throwable，不能沿用前轮异常链，也不能据此声称分配接口已返回。

另有534个同类调用点已通过自动来源／完整类型核对并生成批量汇编接线；这属于准备好的调用点产物，其真实接入和各运行时能力仍分别验证。客户端窗口与世界尚未启动。

606镜像已接入534处批量调用点和[普通 Special 汇编调用](METHOD_HANDLE_SPECIAL_DISPATCH.md)。实际运行越过前述 Special 缺口，监视器归零与严格资源检查通过，新的待实现接口为 ClassLoader.defineClass0。Main 类初始化、方法体、客户端窗口与世界仍未完成。
