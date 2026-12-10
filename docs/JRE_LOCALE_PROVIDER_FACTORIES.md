# JRE 日历服务与捕获工厂

本轮在 Minecraft Java 版 1.21.1 的 Windows x64 自研汇编入口接入日历等语言服务。完整游戏、客户端界面、世界创建及游戏内多核/GPU/内存性能验收仍未完成；Main 三个标记仍为零，System 三个标记为一。

## 实际执行结果

上一版停在尚未提供的 `JRELocaleProviderAdapter.getCalendarProvider`（UID150163）。本轮普通原版入口继续到 `LocaleServiceProviderPool` 的原版方法 UID150222、PC55，随后由规范诊断54136报告尚未选入的 `CalendarProviderImpl.isSupportedLocale(Locale)`（UID149998）。

同一个最终映像的硬件断点观察记录到日历 getter 和 CP216 捕获工厂各执行一次。观察仅操作本项目新建的隐藏进程，不修改 EXE 或汇编指令；调试耗时不作为游戏性能证据。普通运行自然退出86、清理标志7、native error为零、stderr为空。

当前实际停止位置属于原版 Java 方法覆盖边界。客户端登录与世界测试尚未执行，未读取其他启动器的账号或令牌。

## 本轮接入

| 内容 | 已验证范围 |
| --- | --- |
| 原版 Java Code | 新增46个方法、94个完整汇编过程；原版已选方法总数89,335 |
| 原版构造器 | 20个构造器的 Code、调用记录与诊断退休保持一致 |
| 捕获工厂 | 13个自有生成类、39个生成方法、13个引用捕获字段；均按原版 private REF5 协议验证 |
| 分派及异常 | 两个原版调用约束、一张完整接收者表、13个原版异常表；旧接收者及旧过程保留 |
| 堆栈信息 | 原版46行与生成39行分别验证，STE共91,461行 |
| 方法句柄目录 | 26个原版非构造方法及26个生成方法具有真实 Code；原版UID150151的可调用状态保留 |
| 引用保留 | 新增13个强引用单元；完整快照111个区域，所选101个区域、55,091个单元 |
| 最终映像 | 756个对象、483个来源所有者；71个变更对象全部完成指令、数据、重定位和展开信息的 PE 核验 |

新生成类与原版输入分开记账。原版Class状态选择仍为45,298；已有九个命名生成类、3,906个普通生成类及隐藏类账本保持原有身份，再追加本轮13个普通生成类。原版输入、世界与存档未变更。

通用元数据包含构造器、反射、类查询、常量池、Unsafe、类型信息、堆栈访问与生命周期记录。所有最终对象的实际/规范COFF文件独立保存；汇编输入可共享。三个注册表的容量更新还逐字节核对了指令立即数，差异仅为已声明的类型、字段及名称长度常量。

## 修复类加载查询的版本绑定

初次合流后，普通运行报告错误种类7，退出时保留内存并记录native error170。现场定位证明首个相关守卫失败来自 `rimgq_error`，而非最后传播错误的日志系统方法：有限JRT查询仍绑定旧目录版本 `4411205968979063172`，当前目录已经是 `8470266475820862957`。

[`append_namespace`](../scripts/runtime-image-class-query-source.py) 在目录扩展时重新验证完整原版Class、Code、JCLS和注册表前缀，再生成当前版本号及容量的数据。它保持原有两个查询对象（Class21048与21292）、方法事实和排除记录；没有扩大查询范围、放宽守卫、预置定义状态或加入永久负缓存。JSON中的原版Class字面量键经过往返序列化后，也按同一整数Class身份比较。

查询的汇编内核保持原样。修正后的查询数据经过两次独立汇编，再进入完整映像核验和实际入口复跑；版本错误消失，程序继续进入原版日历提供者。

## 验证与文件管理

新增命名空间回归16项及既有查询来源检查19项全部通过。工厂/成员、类查询和堆栈的45项来源测试通过；实际契约的无效输入检查及完整来源逆变换另有独立回执。所有辅助进程隐藏启动并记录日志。

已对70份确认重复的生成汇编改用硬链接，去重1,058,607,809字节。源码、原版输入、存档、两份独立对象及必要验证回执保留。生成物和临时脚本位于忽略的 `.boom`，不提交到Git。

以下路径相对于本机 `.boom/jre-provider-batch-v869-a/`，哈希用于核对本轮实际证据：

| 回执 | SHA256 |
| --- | --- |
| `final-verification-a.json` | `e394be6b9ce8854e22d2fe65aa7c609a072cc0ac94f6ba83e74215f69b3fef3f` |
| `image-b/verification.json` | `74162e2b33ddbe58b61a5a4cf35bf564f105e75c6037337bcf036fa446da2633` |
| `PE-b/verification.json` | `3d3619c0d3461104bafc22bc5dfc94c8573856301175c2536974c43d76dffdac` |
| `run-b/execution.json` | `ad3dd7f1061aaecb4968299e136881d0dad2946fba86dbc0fd5dce56387bdb5e` |
| `calendar-execution-debug-a/verification.json` | `d99b367acb2d7fe7ec6c3ba20b6aac23fdbc0aa9c9960ec2ea136e54d75b6d19` |
| `runtime-image-query-namespace-source-a/verification.json` | `acddd1ef8464adbad09c57d803fb5410f155d6045a31af06c4f066723dd33961` |
| `next-source-a.json` | `8a5f21c0c1bd78dce8a7f69d4d8b69ab36f8391cc02fccea5323df070fda1a49` |
| `storage-cleanup-a.json` | `b6e5cd5f3f1387e22b771cdd8d990985271942fdf70bd575edeb8b741b4f97dc` |

此前阶段见[语言服务原版代码](JRE_LOCALE_PROVIDER_CODE.md)及[JRT类查询与直接缓冲区定义](RUNTIME_IMAGE_CLASS_DEFINITION.md)。
