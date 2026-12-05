# 原始 DMH 静态初始化包装类

本文保留472对象检查点的验证范围；后续880字节整数参数路径及474对象实际入口结果见[整数参数接线](LAMBDAFORM_STATIC_INIT_INTS.md)。

原版启动实际请求的948字节 `java/lang/invoke/LambdaForm$DMH.invokeStaticInit(Object,Object,Object)int` 已接入472对象汇编镜像。只读观察确认首个新类型112177已定义、初始化并保存真实 LambdaForm4925 ClassData，失败根为0；其余七个新槽本次尚未定义。

严格入口检查通过，System三阶段完成、Main110、自然退出70，无超时，诊断行0、清理7、native error0、退出持有monitor0。首次kind20仍为原 `ClassDefiner.defineClass`／UID47313／PC57，但请求已推进到另一份880字节Class。完整游戏、画面、世界、启动器完整启动闭环和游戏内多核优化均未完成。

## 原始语义与独立绑定

948字节Class的SHA256为 `709120cf3268382bb719141fcef135a814f6bc648b0a4a3c7c8bcaf4577b31cd`。[来源规则](../scripts/derived-lambdaform-static-init-source.py)保留原 `internalMemberNameEnsureInit`／UID45856、ClassData helper／UID47111 和完整原Code。两个helper的普通入口及方法体此前已经位于实际原版Code闭包中，本轮没有替换其实现。

PC1调用原初始化helper；局部变量3保存返回的MemberName。PC8转换MemberName，PC11调用原 `linkToStatic(Object,Object,MemberName)int`，PC14执行ireturn。初始化helper、参数顺序、原PC及引用图均保留。

自研[Rust字节码后端](../src/compiler/derived_emit.rs)新增 `StaticKeySignaturePolymorphic`，使用独立kind2完整签名和既有汇编签名查询桥。原native声明UID46748、static/native/varargs属性、PolymorphicSignature注解及Code0身份继续作为来源事实；没有为它生成普通Java方法体。旧mode3 Site64前端保持其原边界，kind1虚调用与kind3特殊调用也保持独立。

[完整键来源器](../scripts/method-handle-link-static-key-source.py)明确没有隐式MethodHandle接收者，用户参数也不含虚调用接收者；尾部MemberName仅作控制参数。键只查询已发布记录，不创建RMN或发布缺失缓存。[支持段](../scripts/derived-lambdaform-static-init-support-source.py)保留ClassData、静态存储、规范Class镜像、原初始化器及失败状态。[Context处理](../scripts/derived-lambdaform-static-init-context-source.py)继续保护仅pending的异常路径。

该检查点的静态初始化来源规则只准入1至32个Object参数及int结果。本轮原始Class有三个Object参数；未将其他参数形态记作已经执行验证。独立完整键和后端可描述精确Object/I参数，后端的非I标量结果继续拒绝。

## 验证范围

| 验证 | 已核对范围 |
| --- | --- |
| Rust库 | 282项通过；新增完整kind2绑定、原声明身份、Object／void引用图及错误种类／旧mode3／非I标量拒例 |
| 原948字节来源与支持 | 四组接受／21拒例，八个独立身份的16个方法及完整ClassData支持重放 |
| 实际生成汇编 | 344项受控ASM检查，覆盖参数、int位值、初始化支持、Context、pending与失败恢复；回调不作为原版目标执行证据 |
| 完整kind2来源 | 八键／16拒例，覆盖接收者、控制参数、种类、mode3混淆、命名空间与完整存储字节 |
| 内联签名 | 新kind2八键／15拒例；旧虚调用四组／21拒例、344项ASM及八键／15拒例回归通过 |
| 实际签名桥与静态分派 | 保留实际生产COFF对象，七组／12次原生请求，使用真实堆、缓存与所有者；覆盖int位值、缺失／错误键、参数顺序、pending及真实GC回调 |
| 开发JDK参考 | 相同948字节执行26项检查，核对延迟初始化、初始化先于目标、初始化仅一次、原目标异常、首次初始化失败及后续NoClassDefFoundError |

受控运行使用实际保留的签名查询桥和typed Static内核，完整实际／规范fixture PE相同。没有修改该运行时内核来获得通过；元数据和目标ASM回调为测试配置。开发JDK仅作对照，未接入交付执行。原版静态目标、目标类初始化成功、虚目标、整数getter返回及ObjectMethods初始化完成仍未得到直接证明。

## 完整镜像

新增八个隐藏身份后，定义库为232槽／29模板，类型、方法、字段及运行时容量为112185、537325、195280和106299；容量不是已加载数量。旧224个隐藏身份和138个普通生成类保留。新增16格ClassData／失败根完成物理COFF核对；提供者根目录为56段／50234格，完整快照66段，FRAME1112字节。原29428格普通静态根及28354条UFST记录保留，没有给新隐藏字段虚授Unsafe权限。

全部七个完整签名来源使用当前容量，共213记录：212个ABI1、一个ABI2；真实汇编规范化调用245次。旧kind1／kind3键分别重放，新kind2键包含在已有支持对象中，不重复链接。MHVD的12,183个声明、约束、分派表编号和叶入口保持，容量及完整接收者行同步更新。

十九个运行时元数据、两个Code／支持对象和二十七个消费者共48组成对汇编，即96次；常量池ROM另行核对。旧完整过程文本保持，注册器容量EQU会改变机器立即数，不能宣称所有旧指令字节保持。最终替换47对象、新增两个、保留423个，共472对象。实际PE核对覆盖全部49个新增／替换对象及三个保留依赖，完整检查字节、重定位、BSS、unwind和命名闭包；不宣称472对象全部重新物化。运行时DLL和65270项PE导出保持。

## 下一实际请求

880字节Class的SHA256为 `64bc5ba8c727df9e72e66cf6a2a06c81707ef9b65dc5095a047335eec27901a0`。入口为 `invokeStaticInit(Object,int,int)int`，原PC1仍调用 `internalMemberNameEnsureInit`，PC11调用 `linkToStatic(int,int,MemberName)int`。该检查点的Object参数来源规则明确拒绝该输入；后续整数参数接线已识别原iload操作数、整数参数与仅局部变量0为输入引用的映射，保留原helper、kind2和非引用int结果。

回执保存在忽略目录 `.boom/lambdaform-static-init-v762-a`：`component-audit-a.json`、`source-tests-a`、`native-tests-a`、`jdk-tests-a`、`static-key-source-a`、`static-runtime-fixture-a`、`static-runtime-native-a`、`inline-tests-a`、`SignatureSource/qualified-b`、`image-a`、`PE-a`、`run-a`、`frontier-a`、`next-frontier-a.json` 和 `next-source-a.json`。本轮没有使用账号、Computer Use或JVM回退，也没有执行画面或世界验证。
