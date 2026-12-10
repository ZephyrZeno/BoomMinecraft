# JRT 类查询与直接缓冲区定义 v866

2026-12-10。原版启动链已实际调用汇编实现的
`ClassLoader.defineClass2`，经过真实 JIMAGE 内存租约和托管 byte[] 复制，
进入既有的严格类定义服务。完整原版、客户端、世界及游戏侧性能验收仍未完成。

## 原停点的真实原因

v865 报告保留的 UID67882/PC17 是较早的 Java 调用坐标，不能据此判定
`String.hashCode` 缺失。对同一未改动 EXE 的硬件观测定位到共享归档查询：
请求的是平台加载器下 `jdk.localedata` 的
`sun/util/resources/cldr/provider/CLDRLocaleDataMetaInfo`，原归档没有该条目。

新增查询只接受经过原 Class、已选择 Java Code、TYPE、完整名字和实际 JCLS
连接检查的有限服务提供类。当前为 CLDR 和 NonBase 两个原版提供类。
在同一共享锁下，只有 Core 没有加载记录且完整定义状态为空时，才返回
“尚未加载”。已有正记录继续执行原有身份检查；预留、损坏或生命周期不匹配
仍报告错误。没有永久负缓存，也没有扩大任何全局完整性标记。
其他加载器和名字继续使用原归档路径。

这使原版 `BuiltinClassLoader` 能继续执行自己的模块定位、ModuleReader、
CodeSource、SecureClassLoader 保护域和 ByteBuffer 定义包装器。
查询本身不构造 Class，不提交定义，不预置 Java 静态字段。

## 汇编 Native2 路径

保留原始 ClassLoader 的 native 声明41576、类初始化、Frame/Trace 和七槽参数。
仅移除其已被实现的诊断过程，原诊断行和所有其他诊断字节保留。
既有 Trace32/STE 行已完整存在，无需新增 Java Code、方法编号或伪造调用元数据。

新服务核对原始 DirectByteBuffer/DirectByteBufferR 的实际类型与字段布局、
显式 offset/length、容量、position/limit 及真实 JIMAGE 或 NativeOwner 范围租约。
持有租约后才能复制；offset 不再与 position 重复相加。
复制结果是当前正常堆中的 byte[]，通过物理强根保活，然后直接调用严格
`boom_class_define_builtin`。原 Java preDefineClass/postDefineClass 和
ModuleReader.release 路径继续保留，不重复调用 Java 包装器。

为64个服务槽登记512个 oop 根单元。普通根、Class/Module/Loader 根和现有
提供者根保留。退出时在 Java 用户、工作者和原库卸载结束后执行 drain，
先于堆销毁及 JIMAGE/NativeOwner 关闭。失败的租约保留令牌供清理重试；
清理失败沿用保留 VM 内存的错误出口，不改写原 Context。

## 实际入口结果

三个阶段分别保留了原始运行回执：

| 镜像 | 实际停止位置 |
| --- | --- |
| v865原镜像 | 共享归档找不到平台提供类，kind20 |
| 仅接入查询 | 原 ByteBuffer 包装器调用尚未实现的 native41576，诊断行107219 |
| 查询与 Native2 合流 | 严格类字节匹配器缺少该平台类，kind20、首诊断行0 |

合流镜像含751个对象，本次替换3个、增加5个，保留743个；8个变更对象经过
完整 PE 字节、重定位、BSS、权限和 unwind 校验，并绑定实际引用的保留目标。
既有对象沿用来源准入，没有声称重新完成全部751个对象的源码审计。
实际 PE 含110个根跨度，其中100个选入提供者跨度、55,078个单元；
普通静态根73,063个、Class/Module/Loader根116,253个。

原版调用 Native2 时 Context 健康，offset0、length8810，保护域和来源字符串
均非空。硬件观测保存了匹配器实际收到的全部类字节，SHA256为
`b4e5947a8564ca31ea7090d70b0d84fded00797bc929ce662a3410f163fc03ca`，
与原始21048类完全相等。观测没有修改 EXE、汇编或指令字节；调试时序不作为性能证据。

进程自然退出70，System三个阶段均返回，Main三个标记仍为零。
最终清理标志7、native error0、stderr为空。UID43435/PC10仍是保留调用坐标；
首次写入 kind20 的实际过程为 `boom_class_bytes_match`，不能据此补错 Java 方法。
尚未证明目标 Class 提交定义、Main 启动、世界创建或客户端启动。

## 验证与边界

- 查询：19项来源测试、36项实际汇编用例，覆盖预留/撤销、完整状态、原错误、
  生命周期、元数据及原归档分流。Core夹具令牌不冒充真实 Class。
- Native2：21项来源测试、26项实际汇编用例，覆盖正常堆/数组、两个内存拥有者、
  读写租约、边界、GC根、失败令牌保留和 drain。该独立夹具的严格 Native1
  回调明确是普通 oop 测试令牌；真实原版调用证据来自上面的实际入口。
- 当前构建编译器重新核对445个 Rust/native 输入，22项 Source 与61项 emitter
  测试及实际构建通过。该编译器是开发构建工具，游戏执行仍为汇编。
- Java编号、原始 Java Code、类型/字段容量、89,288个已选择方法及45,298个
  已选择类状态不变；STE仍为91,375行。

下一步为实际请求的21048类及必需的原引导接口补充精确字节和定义记录。
原模块、真实保护域、父/接口加载、预留/提交与 addClass 仍须逐项通过。
任意 JRT 类、模组、自定义加载器、完整异常/等待及字节码验证器不在本次支持范围。
游戏侧多核、GPU和内存性能尚无完整游戏验收结果。

## 本地回执

生成字节、对象、EXE和一次性驱动均在忽略的 `.boom/hashcode-domain-v866-a/`。
该目录名保留最初的排查主题，当前原因以上述实际首写证据为准。

| 回执 | SHA256 |
| --- | --- |
| `query-source-g/verification.json` | `4587a22e3a2866bad006129b76c63c48d4c9ad2b69cd6f6035b59b8a145d7597` |
| `define-buffer-source-d/verification.json` | `74c4e48053722a819d230902a58162a9a8a0b2d97a0ab6acf43b28e6a5fee893` |
| `buffer-PE-a/verification.json` | `464942bb646ce98a679c25693a661a9298e3c05a03564caa5c10b7c8b938a6c4` |
| `buffer-observation-a.json` | `0b71594765a1d8a13f5f095a239f8660c18dc65bbc3cdd10fc5fa735016893d5` |
| `buffer-frontier-a.json` | `b571531f9f68199f9f49013453b2271ca0cb7f8ba76f05bd46fcd31c046a3c46` |
| `final-verification-a.json` | `54ac46f55d8cb68f7506af985f8d6b495d4f7903b6c3469f95e496bc73b5b620` |

实现位于 `native/providers/class_runtime_image_query.asm.inc`、
`native/providers/class_define_buffer.asm.inc` 及各自的正式 Source 生成与测试模块。
已有[内建定义服务](CLASS_DEFINE_BUILTIN.md)和[原类字节匹配器](CLASS_BYTES_MATCH.md)
继续承担实际定义事务与完整字节检查。
