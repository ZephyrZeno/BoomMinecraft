# 原版语言服务代码接入 v868

2026-12-10。继[原版 CLDR 类定义提交](RUNTIME_IMAGE_CLASS_DEFINITION.md)后，
原 `JRELocaleProviderAdapter.getLocaleServiceProvider(Class)` 已通过自研后端
接入实际汇编入口。当前继续停在日历提供者 getter，Main、客户端和世界仍未启动。

## 接入范围

原方法 UID150151、Class16815，Code451字节。自动选择与独立原字节码回放
提取15个完整汇编过程，包括原入口、方法体及13个分派过程。
原 Class、方法描述符、Code、类状态和编号保留；没有宿主语言游戏逻辑或 JVM 回退。

13张原始完整接收者表及13条约束经正式 Source 生成器重放，追加到当前
selected-dispatch 来源单元。保留全部旧表和过程，不剪裁接收者。
13个延迟目标中9个已有真实诊断；另外4个经过原 Class/Code/CP 来源检查，
补为明确的未选择方法停点，不冒充实现。最终仅退休已经实现的150151停点。

Trace32原行已含正确的 flags0/Code451，无需修改。STE增加一行至91,376行，
保留所有原有行、名字和行号数据。MHCT仅在入口/方法体的两份独立 COFF
资格通过后，将150151从pending改为ready；NMTH签名可解析和MHRM的
CallerSensitive字段保持原义，均不能替代实现资格。
四个新增诊断的MHCT保留双空指针gap，不据此授予额外调用权限。

当前完整Row32视图可以通过正式 renderer 重放整份数据段，与实际配对汇编相等；
保留原EXTERN前缀次序后，整个汇编逐字节相等。旧append模型属于历史来源，
后续扩容必须以当前实际MHCT来源为基底。

## 实际验证

合流镜像752对象：替换4个、增加1个，保留747个。
5个变更对象的全部机器字节、重定位、BSS、权限与unwind经实际PE校验；
实际引用的保留目标与当前对象绑定。没有宣称重新审查全部752个对象的源码。
根仍为110个跨度，含100个选入提供者跨度、55,078个单元。
原始选择增加为89,289个方法、45,298个类状态；编译器445个输入保持当前。

原版入口自然退出86，System三个阶段返回，Main三个标记仍为零。
新方法实际执行到PC432、invokevirtual CP111，然后进入明确诊断54218，
对应原UID150163 `JRELocaleProviderAdapter.getCalendarProvider()`。
报告中的150151是调用者，不能继续把它当作缺失实现。
完整table31255的三个接收者均指向150163；本次未单独观测实际接收者身份。
最终清理标志7、native error0、stderr为空。

下一步的独立自动Source探测已一次选择27个请求根，依赖闭包共47个原方法、
109个完整过程，未新增native或类状态。但仍有13个明确的工厂协议待接入；
Source探测、合同检查和缓存代码不计作这些工厂已可运行。
该批量候选没有代替上述真实运行结论。

完整原版、客户端、世界、模组兼容、汇编Vulkan游戏渲染和游戏侧性能验收仍未完成。
游戏执行使用汇编；Source生成、核对和构建程序属于开发工具。

## 本地回执

位于忽略的 `.boom/jre-locale-provider-code-v868-a/`，生成输入、ASM、OBJ、
EXE、日志和一次性脚本均不提交到Git。

| 回执 | SHA256 |
| --- | --- |
| `support-source-intake-a/verification.json` | `4a1617bb08291410b3a2c5a49d5b2d3be39dfb8de0a237f4d38b5fb3d6cc9332` |
| `support-source-intake-a/lazy-diagnostic-verification.json` | `21d7e3dd51fc2f338c5cf99c12c5310f93a75c70eb984d1fc8453f726a23d51d` |
| `PE-a/verification.json` | `a94abb9b9dca82d634dc7039b116758634c6192ab1a6534da861814a01a07787` |
| `native-observation-a.json` | `e9da121f8c440e174de62be4e6fc3561847f91d6a15985baaff72dd421fddf4f` |
| `final-verification-a.json` | `57644d6fae3c3243de42622f37ed284ca15dd411097327a9e1410079232c81bd` |
