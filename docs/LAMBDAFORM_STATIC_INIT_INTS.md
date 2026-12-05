# DMH 静态初始化的整数参数

后续[初始化long入口](LAMBDAFORM_STATIC_INIT_LONG.md)扩展了精确J参数，复用参数槽、引用图和独立类型编号检查，并回归本页的Object/I/I输入。以下保留本阶段的原始验证范围。

本文保留474对象检查点的范围；后续非初始化long入口与476对象镜像结果见[静态long参数](LAMBDAFORM_STATIC_LONG.md)。

原版启动实际请求的880字节 `LambdaForm$DMH.invokeStaticInit(Object,int,int)int` 已接入474对象汇编镜像。只读观察确认类型112185已定义、初始化并保存真实LambdaForm4925 ClassData，失败根为0；其余七个新槽本次尚未定义。首次停止仍位于原 `ClassDefiner.defineClass`／UID47313／PC57，但请求已变为868字节的 `invokeStatic(Object,long,long)int`。

严格入口检查通过：System三阶段完成，Main110，自然退出70，无超时，清理7、native error0、退出持有monitor0。完整原版、世界、客户端画面、启动器完整启动闭环和游戏内多核优化尚未完成。方法生成数量、受控测试数和链接对象数均不能换算为游戏完成百分比。

## 原始参数与引用图

880字节Class的SHA256为 `64bc5ba8c727df9e72e66cf6a2a06c81707ef9b65dc5095a047335eec27901a0`。[来源器](../scripts/derived-lambdaform-static-init-source.py)按描述符核对原始aload／iload、局部变量索引、指令顺序及PC，保留 `internalMemberNameEnsureInit`／UID45856和原 `linkToStatic(int,int,MemberName)int` 的Code0声明／UID46748。局部变量3保存返回的MemberName，PC8转换，PC11执行kind2调用，PC14执行ireturn。

[支持段校验](../scripts/derived-lambdaform-static-init-support-source.py)独立推导并逐条核对全部原始PC的引用图，拒绝缺失、额外或重复PC。入口仅局部变量0为引用；调用前引用局部变量为0、3，操作数引用仅索引2的MemberName。两个int参数及int结果均不作为GC根。首个参数仍是用于取得MemberName的MethodHandle；完整kind2键没有隐式接收者。

该初始化来源规则支持首个Object及其后的精确Object／I参数、I结果；当前执行证据分别覆盖Object/Object/Object和Object/I/I两份真实输入。原虚调用来源规则、旧mode3、kind1及kind3边界保持。Rust后端本轮没有修改，复用已有编译器和282项库测试，并核对全部当前Rust输入相同。新增生成方法的游戏执行代码仍为汇编。

## 验证范围

| 验证 | 结果与范围 |
| --- | --- |
| 新880字节来源 | 四组接受／26拒例，包含int局部变量、int操作数错误入根、MemberName缺根及PC清单篡改 |
| 新生成Code | 440项受控汇编检查，覆盖整数边界、64位输入的低32位、参数顺序、Context及pending |
| 原948字节回归 | 四组接受／24拒例、344项受控汇编及26项开发JDK对照 |
| 新880字节JDK对照 | 26项，检查延迟初始化、仅初始化一次、初始化先于目标、目标异常及初始化失败次序 |
| 实际生产签名桥和typed Static | 九组／19次请求，保留真实堆、缓存和所有者；新增I/I参数流和整数位值形似堆地址的真实回收检查 |
| 完整键及内联签名 | 新八键分别通过16及15个拒例；八个来源所有者共221键，261次真实汇编规范化 |

GC检查确认仅以int参数位值出现的不可达对象会被实际回收。受控Code和静态分派的目标由汇编回调提供；开发JDK仅作语义对照，均不作为原版目标执行证据。原版静态目标、目标初始化成功、虚目标、整数getter返回及ObjectMethods初始化完成仍未得到直接证明。

## 完整接线

追加八个独立隐藏身份后，定义库为240槽／30模板，保留此前232个身份和138个普通生成类。类型、方法、字段及运行时容量分别为112193、537341、195288和106307；容量不等于实际加载数量。新ClassData／失败根共16格，提供者根57段／50250格，完整根快照67段，FRAME1128字节。普通静态根29428格及UFST28354条保持。

十九个运行时元数据、二十八个消费者及两个Code／支持单元共49组成对汇编、98次ML；常量池ROM单独核对。旧过程文本保持，三个注册器的容量EQU按新上限重编译；不宣称其机器立即数未变。最终替换48对象、新增两个、保留424个，共474对象。实际PE核对覆盖全部50个改变对象及三个保留依赖，包括字节、重定位、BSS、unwind和命名闭包；没有把474对象全部记为本轮重新物化。192个元数据所有者均位于实际图中且唯一，运行时DLL和65270项PE导出保持。

MHVD的12,183个原声明、约束、分派表编号和入口保持，容量与DSPV接收者行同步；221个完整签名含220个ABI1和一个ABI2。新八个kind2键留在新支持对象内，没有重复链接签名支持单元。

## 下一实际请求

868字节Class的SHA256为 `00a1c06110bb5d3397bdcdb46061207de917aed43d8a25a35b9743cd2ef313a1`。入口 `invokeStatic(Object,long,long)int` 在PC1调用原 `internalMemberName`／UID45855；该普通helper的Code已在原版闭包中。两个long分别从局部变量1、3装载，MemberName存于局部变量5，PC13调用 `linkToStatic(long,long,MemberName)int`。该入口使用非初始化helper，需保持与本轮初始化路径的语义区别。

当前初始化来源规则明确拒绝此入口。下一步需要独立准入原非初始化静态形态，补齐J参数、category2局部变量／操作数及非引用图，并重新核对完整kind2签名、汇编运行时分派与实际入口；尚未把这些工作记作完成。

回执位于忽略目录 `.boom/lambdaform-static-ints-v763-a`，包括 `component-audit-a.json`、来源／原生／开发JDK测试、`SignatureSource/qualified-b`、`image-a`、`PE-a`、`run-a`、`frontier-a`、`next-frontier-a.json`、`next-source-a.json`及192所有者的 `context-current/handoff.json`。没有使用账号、Computer Use或JVM回退，没有执行画面或世界验证。
