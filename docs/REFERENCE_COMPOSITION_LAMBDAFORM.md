# 引用组合 LambdaForm 的汇编翻译

已为上一轮实际捕获的 876 字节 `java/lang/invoke/LambdaForm$MH` 建立来源检查、汇编翻译及验证。**本记录中的新定义尚未接入实际游戏映像；最近一次实际原版入口仍为 [542 对象映像](ORIGINAL_STATE_BATCH.md)，完整游戏启动尚未完成。**

## 原版语义与实现

原始 Class SHA-256 为 `01a161d133b16975483e1ffb69435f0c348c792a2bd8149d0c3d0f003e269dcf`。入口为 `invoke(Object,Object)Object`，另有真实的 `<clinit>` 和 `_D_0` ClassData 字段。

该入口读取原版 `BoundMethodHandle$Species_LL` 的两个 final 引用字段，先用 `argL1` 调用输入，再用 `argL0` 调用中间结果。没有用宿主语言重写这段游戏侧逻辑：现有自研字节码后端翻译全部原始指令，新模块提供严格的来源、绑定和异常边界检查。

| 顺序 | 原版字段 | 字段 ID | 原始接收者偏移 | 调用 PC |
| --- | --- | ---: | ---: | ---: |
| 第一阶段 | `argL1` | 28440 | 40 | 15 |
| 第二阶段 | `argL0` | 28439 | 32 | 31 |

两个调用共享 CP 22，绑定原版 `MethodHandle.invokeBasic` 的 Code0 声明 UID 46746；运行时服务使用现有汇编接口。没有为该原生声明伪造 Java 方法体。ClassData 使用已选定的原版 `MethodHandles.classData`，UID 47111。

新增模块：

- `derived-lambdaform-reference-composition-source.py` 核对完整原始程序、局部变量顺序、字段来源及偏移、初始化器和定义参数。
- `derived-lambdaform-reference-composition-support-source.py` 复用已维护的汇编 ClassData 发布与签名调用支持，核对两处调用及引用映射。
- `derived-lambdaform-reference-composition-context-source.py` 为两次调用保留 kind/pending 错误和首个失败现场，并保留完整源码逆变换记录。

预留的八组独立定义保留所有旧身份。候选容量为 116,028 个类型、548,766 个方法和 196,422 个字段；这组容量属于待接入的候选命名空间，不是已经运行的游戏映像。

## 已完成验证

| 范围 | 结果 |
| --- | --- |
| 原版来源与定义参数 | 拒绝 23 种局部变量、字段属性、调用及定义域损坏 |
| 支持及 Context 源码重放 | 完整输出一致，拒绝 16 种绑定、引用映射及调用位置损坏 |
| 编译与汇编 | 八组定义全部实际/规范输出相同；Code 与支持两个组件各汇编两次，非调试 COFF 完全一致 |
| 受控原生执行 | 352 个用例通过，执行真实翻译出的汇编及汇编测试服务 |
| 开发 JDK 对照 | 直接加载同一份原版 Class，26 个用例通过，四个原版依赖类的摘要一致 |

原生用例检查两次调用的先后顺序、完整 64 位引用、中间或最终空结果、普通入口与 body 入口、ClassData 初始化以及每一阶段的 kind/pending 失败保留。JDK 用例另检查真实方法句柄的组合结果、异常对象身份、空接收者和错误类型。

受控原生服务没有执行原版 MethodHandles、托管堆或 GC。开发 JDK 仅用于对照，不属于交付运行时或游戏回退。引用映射已做源码检查，尚未通过新模板的真实堆回收测试。

## 继续接入

下一步将候选定义加入完整命名空间及运行时数据，更新签名、字段、Class、帧和根目录，再链接和验证新的 EXE，执行原版入口。现有汇编 Vulkan、游戏内多核/GPU/内存优化及最终自动启动流程仍需完成整体验证。

本地回执位于忽略目录 `.boom/lambdaform-reference-compose-v786-a/`：`source-preparation-a.json`、`emit-a/verification.json`、`code-machine-a/verification.json`、`source-tests-a/verification.json`、`support-tests-a/verification.json`、`native-tests-b/verification.json` 和 `jdk-tests-a/verification.json`。原始输入、生成物、临时脚本及测试进程输出均未提交到 Git。
