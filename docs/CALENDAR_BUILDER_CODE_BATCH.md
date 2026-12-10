# 日历构建原版代码批量接入

本轮继续 Minecraft Java 版 1.21.1 的 Windows x64 自研汇编入口：从22个已选择状态的日历类中发现27个尚未接入的可翻译方法，按原版依赖规则扩展为28个方法、80个完整汇编过程。没有 JVM、GraalVM 或 Rust 游戏运行时回退。

**完整原版、客户端界面、世界创建及游戏内多核/GPU/内存性能验收仍未完成。** 代码批次接入不表示其中每个方法都已执行。

## 实际执行边界

上一版停在 `Calendar.Builder.setLocale`（UID62399）。本轮真实入口已越过该方法覆盖边界，继续到已具有原版Code的 `LocaleProviderAdapter.toLocaleArray`（UID150224、PC16），由规范诊断1046报告尚未接入的动态调用 `boom_batch_call_16820_202_186`。

该指令为原版CP202的 `invokedynamic`：通过 `LambdaMetafactory.metafactory` 创建 `IntFunction`。这里缺少的是动态调用工厂实现，不是 `toLocaleArray` 的Java方法体；二者分别记账。

普通运行自然退出86，清理标志7、native error为零、stderr为空；System三个标记为一，Main三个标记仍为零。没有客户端窗口、账号登录或世界测试，未把开发入口进展计作完整游戏启动。

## 已验证接入

| 内容 | 范围 |
| --- | --- |
| 原版Java方法 | 新增28个：25个普通方法、2个构造器、1个类初始化方法；已选总数89,765 |
| 汇编过程 | 80个完整过程，核对原版Class/Code与自研后端缓存来源，并进行两次独立汇编 |
| Class状态 | 新增原版 `JulianCalendar` 状态，原版已选总数45,312；原版ID与命名空间容量不变 |
| 分派与构造调用 | 24个原版调用约束、5张完整接收者表、2个就绪构造调用；未裁剪接收者 |
| 存储与堆栈 | 5个原版静态字段绑定、2个真实零初始化引用单元；普通静态根73,111，STE行91,891 |
| 方法句柄 | 25个普通方法在真实Code配对后更新可调用状态；其他行及既有生成类保留 |
| 最终映像 | 759个对象、486个来源所有者；7个变更对象完整核对PE指令、数据、重定位、展开与引用闭包 |

新增Class描述符保持未初始化状态，由原版汇编初始化过程写入常量和执行类初始化。新增引用单元先核对真实COFF的可写BSS位置，再核对最终PE位置；没有预置初始化成功状态。

## 构造回调自动闭合

合流前扫描整个候选COFF图，提前发现新Class状态暴露的一个未选择构造器回调（UID149500）。[`original-constructor-pending-append-source.py`](../scripts/original-constructor-pending-append-source.py) 将原版构造声明及来源资格验证所得的规范停点追加到现有库，逐字节保留原库与共享汇编辅助过程。

该追加只表达“尚未实现”，不生成Java实现、不选择Class、不返回假成功。两个已被真实代码替代的构造器停点退休，追加一个待实现回调后剩余42,364个。九个普通诊断入口同时退休；原诊断表索引及其余入口保留。

新增9项回归检查通过，覆盖完整逆变换、重复/无效UID、来源身份、旧库改写、伪实现声明及共享过程重复。此前发布的构造来源验证器保持字节不变，新追加功能位于独立模块。

## 文件管理与证据

辅助进程均隐藏启动并写入日志。已对8份确认重复的生成汇编改用硬链接，去重267,863,470字节；两份独立对象、原版输入、存档及必要回执保留。生成产物与一次性脚本位于忽略的 `.boom`，不提交到Git。

以下路径相对于 `.boom/calendar-builder-code-v871-a/`：

| 回执 | SHA256 |
| --- | --- |
| `final-verification-a.json` | `b70ce6afdc58aaba594f6e448122a57519e5f83d4a5a40a7587ea950fb4a74a0` |
| `image-a/verification.json` | `ef46ea56f14bd7dee8b0d03a5006fb67f28fce379701a907ba78a015cfff158a` |
| `PE-a/verification.json` | `0d4d51de805cfc87aba4dd0839965664d3317d1d9ac2c238740ac7c6aabc4c92` |
| `next-source-a.json` | `20d9b3e13d7d6673e3ecec917e71b33619ac7c7e56974c6a44eb17b26e325fc3` |
| `next-protocol-a.json` | `399dca6532c139cc2a7180e4eba05394321491dee9d0e0b60e50f51382f2572e` |

此前阶段见[语言服务原版代码批量接入](LOCALE_SERVICE_CODE_BATCH.md)。后续从已记录的动态调用工厂继续批量接入与实际入口验证。
