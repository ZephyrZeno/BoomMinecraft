# 汇编 Vulkan 渲染后端

2026-11-30，用户明确指定“用 Vulkan 进行重写”。交付图形后端据此固定为 Vulkan。
自研 Java 字节码到 x64 汇编的编译器路线、完整原版 1.21.1 优先、启动器只启动游戏、
禁止 JVM/GraalVM 回退和账号测试边界继续生效。

原版调用适配继续按矩阵、颜色、uniform 字段和线程身份逐步接线。
[Java 渲染线程身份检查](VULKAN_JAVA_RENDER_THREAD.md)现已用汇编比较真实 Java
线程对象；七组29次 CPU 查询验证同一对象、不同对象、未绑定和第二线程行为。
它尚未取得生产客户端注册表与原静态根的绑定，原版 `assertOnRenderThread` 的
异常路径和实际绘制调用仍待接入。当前406对象原版入口开发镜像没有链接图形组件，
完整客户端和世界尚未启动。

新增[GUI 参数组合捕获](VULKAN_GUI_UNIFORM_CAPTURE.md)，由汇编依次核对真实 Java
渲染线程、必需字段、矩阵及静态颜色数组，再发布 Vulkan uniform 快照。该入口
已通过9组／234次独立 CPU 捕获测试。随后复用十个汇编对象组成同一 DLL，真实
GPU 使用三次堆捕获值执行原版 GUI 着色器，4×4 RGBA图像的全部64字节与参考相同。
它保持独立的有限契约；生产 shader/resource 归属、根作用域与原版绘制入口仍需接通。

[RenderSystem 初始化的三个 Lambda 来源后端](VULKAN_RENDER_SYSTEM_LAMBDAS.md)继续补齐
原 clinit 的编译接线，生成三个真实普通 Class、九个方法和原 PC41/59/77 的绑定入口。
完整来源重放与六组／14拒例通过，机器构建、全局客户端元数据和实际原版初始化尚未执行。

## 实现边界

项目自有的 CPU 游戏逻辑、渲染适配、资源管理、任务调度、同步和呈现逻辑使用 x64
汇编。Win32 与系统 `vulkan-1.dll`/显卡驱动提供平台接口；调用这些接口不改变自有
运行时代码的语言。Vulkan 是显式 GPU API，并非另一种实现语言。
[Khronos Vulkan 说明](https://docs.vulkan.org/guide/latest/what_is_vulkan.html)

翻译器、资源生成器、着色器编译与构建工具可以使用其他语言，自动置于启动流程。
游戏运行时不加载第三方 C/C++ OpenGL 到 Vulkan 渲染层，也不依赖 JVM 渲染桥。
原版着色器经启动编译生成 SPIR-V，运行时加载生成物并调用 Vulkan；GPU 最终指令由
显卡驱动生成，不能宣称 x64 汇编直接在 GPU 上运行。
[Khronos 离线着色器示例](https://docs.vulkan.org/samples/latest/shaders/README.html)

既有 `win32_window_owner.asm.inc` 的窗口所有权与消息机制可复用。
`wgl_context_owner.asm.inc` 和上游 GLFW DLL 调用契约只保留为开发对照。
交付应用不导入或动态绑定 `opengl32.dll`、WGL，亦不通过上游 GLFW 的 C 实现建窗。
显卡驱动自身的内部模块依赖与应用主动调用 OpenGL 是不同的检查对象，不能仅靠
驱动 DLL 文件名判定应用后端。

## 原版调用到 Vulkan 的路径

```text
原版 1.21.1 Class/Code 与渲染资源
  -> 有来源记录的构建期渲染适配
  -> 自研汇编渲染状态、资源与命令录制
  -> Vulkan loader / GPU 驱动
  -> GPU 与 Win32 surface 呈现
```

保留原始 Class/Code/调用 PC、完整描述符、原资源摘要和适配规则版本。构建产物同时
记录原始身份与渲染适配来源，不把重定向的入口说成执行了原始 OpenGL 原生实现。
渲染适配独立于一般 Java 字节码语义，不借此修改世界规则或数值结果。

| 原版输入契约 | Vulkan 交付责任 |
| --- | --- |
| GLFW 建窗、OpenGL/context hints | 自有 Win32 窗口；Vulkan surface；渲染选择等效于 NO_API，不创建 HDC/HGLRC。记录每个被转换的原版 hint。 |
| `GL.createCapabilities`、GLX 设备查询 | 有来源的适配入口初始化 Vulkan，并按实际已实现的功能提供兼容视图。未知功能明确拒绝，不伪造 GL 能力或调用 WGL 探测。 |
| buffer、texture、sampler、framebuffer、program 与状态调用 | 汇编对象表、资源版本、描述符与管线缓存；实际资源是 Vulkan 对象。原 GL 名称可以用于输入语义，不能绑定到系统 OpenGL 实现。 |
| uniform、顶点格式、draw 与 clear | 汇编状态快照转换为管线/描述符和 Vulkan 命令；核对坐标、深度、裁剪、混合、颜色空间及纹理采样规则。 |
| 原版着色器与资源包定义 | 启动时解析资源、转换绑定/布局和着色器约定，生成 SPIR-V 与接口元数据。源码、defines、资源覆盖顺序、适配版本均进入缓存键。 |
| swap、vsync、resize、最小化 | acquire/submit/present、实际支持的 present mode、swapchain 代次与重建。零尺寸窗口暂停呈现；不把原版交换入口映射成空操作。 |
| Java 回调与资源关闭 | 独立的汇编回调/JNI 桥、真实 GC 根、线程与重入规则；GPU 完成后再退役资源。Native-only 窗口或 GPU 用例不证明此层已接通。 |

原版 1.21.1 Window 的六个 OpenGL hints、`GL.createCapabilities` 和 `SwapBuffers`
路径已经从锁定字节码定位，详见 [窗口来源契约](CLIENT_WINDOW_WIN64.md)。这些是需要
适配的输入，不再是交付端创建 OpenGL 3.2 上下文的要求。

## 初始设备与资源协议

第一实现以 Vulkan 1.2 及 `VK_KHR_surface`、`VK_KHR_win32_surface`、
`VK_KHR_swapchain` 为目标，实际版本、扩展、queue family、内存类型、格式与 surface
能力均查询后再使用。系统 loader/GPU 的宿主探测只证明环境具备条件，不算汇编组件
执行成功。缺失能力、软件设备、设备丢失与创建失败必须保留真实错误和回滚状态。

每个 renderer 拥有明确的 instance、device、queues、command pools、fences/semaphores、
buffers/images/memory、surface 和 swapchain。native 存储固定地址，生命周期与 Java
对象/GC 根分别记录。创建失败按依赖逆序回滚；清理失败保留仍有效的句柄与重试状态。
部分成功的创建不发布可用 renderer。

Vulkan surface 使用全新的自有 HWND，不复用设过 WGL 像素格式的窗口。
同一个 HWND 先后混用图形 API 存在平台生命周期问题；Win32 surface 和 swapchain
必须遵守当前 extent 与窗口生命周期。
[Win32 surface 合同](https://docs.vulkan.org/refpages/latest/refpages/source/VK_KHR_win32_surface.html)
· [WSI 规范](https://docs.vulkan.org/spec/latest/chapters/VK_KHR_surface/wsi.html)

fence 只在确实将提交使用它的任务时复位；acquire 失败不能留下永久未完成的 frame。
present 用的同步对象按实际 image 生命周期管理，不能仅凭 CPU 帧索引复用。
submit fence、`vkQueueWaitIdle` 或 `vkDeviceWaitIdle` 本身不能作为未扩展 present
操作已消费等待信号的证明。首实现须使用有规范依据的 image 重新 acquire/wait
协议及呈现完成机制；需要 maintenance1 present fences 等扩展时，先查询并启用其
feature。缺失严格完成条件时明确拒绝该呈现路径，不把离屏成功或 idle 当作安全关闭。
[Khronos swapchain semaphore 生命周期](https://docs.vulkan.org/guide/latest/swapchain_semaphore_reuse.html)
resize、out-of-date、suboptimal、surface/device loss 与关闭均须有独立状态转移。
回收前证明 GPU 和呈现侧已退出相应资源的使用，不通过每帧无条件 device-idle 冒充
最终性能方案。

## 多核与内存优化

汇编工作者可以并行做资源准备、网格构建和命令录制。每个录制线程拥有自己的
command/descriptor pool；共享 queue 的提交和需要外部同步的对象由明确所有者串行
管理。Vulkan 不会自动把原版单线程逻辑变成多核，必须保留游戏依赖与提交顺序。
[Khronos 线程规则](https://docs.vulkan.org/guide/latest/threading.html)

显存分配由汇编分配器按 memory type、对齐、预算和资源寿命分块管理；staging、
上传批次、barriers、读回与延迟销毁都计入正确性和性能成本。不得在 GPU 仍使用资源时
因 Java 回收而立即释放句柄。首版可先使用简单可验证的分配策略，优化另需实际证据。

## 启动、缓存与模组边界

启动器仍只有正常启动入口。输入锁定、Java 翻译、渲染适配、着色器 SPIR-V 生成及
管线缓存准备由启动流程自动完成，不增加编译/翻译按钮。

缓存键至少覆盖游戏/资源摘要、资源包覆盖顺序、适配规则、SPIR-V 目标、管线接口、
GPU/驱动身份和所需功能。类加载器、模组变换链与资源版本分开建模；变换命中时必须
失效相应代码、着色器和管线，待旧 GPU 工作退役后再回收。

第一阶段实现完整原版，模组另行准入。依赖额外 GL 扩展、原生库互操作或替换 renderer
的模组不能因 Java 类成功翻译就记作兼容。运行时出现启动缓存未覆盖的新着色器或
资源重载时，先明确记录未支持的路径；不能静默调用运行时 C 编译器或 OpenGL 回退，
也不能在该缺口未解决时宣称完整资源包行为已通过。

## 验证门槛

1. 从汇编创建 Vulkan instance/device/queue，校验真实硬件、ABI、版本和函数指针归属。
2. 原生 GPU image clear、transfer、host readback，核对像素与显存/host 同步、错误回滚。
3. 自有隐藏 HWND/surface/swapchain 完成 acquire-submit-present、resize 和完整关闭。
4. 原版调用适配、SPIR-V、纹理/顶点/深度/混合与回调根分别通过正确性验证。
5. 从实际原版客户端入口显示原版内容、稳定呈现，再验证隔离世界、存档与多核/内存收益。

每层单独保留真实执行范围。宿主能力查询、离屏颜色清理、交换链示例、服务器帮助
输出、原版类初始化或历史 WGL 验证都不等于原版客户端启动。交付检查同时核应用
imports/动态绑定来源、实际加载路径与 Vulkan 调用链，禁止把 OpenGL 实现藏在适配层。

当前状态：[汇编 Vulkan 基础组件](VULKAN_RENDER_OWNER.md)、
[窗口与回调网关](CLIENT_WINDOW_GATEWAY.md)、
[原版 blit_screen 着色器构建](VULKAN_SHADER_TRANSLATION.md)和
[版本化帧资源协议](VULKAN_FRAME_OWNER.md)已分别完成组件验证。帧资源协议的
12 项源码检查和 13 组／351 次原生请求通过，包含真实 GPU 渲染通道清色与呈现、
独立自有图像读回、提交和呈现的不同完成条件、取消、超时、内存不足与重连。
读回图像不是展示图像；受控设备丢失不是物理驱动故障。

[原版 blit_screen 汇编绘制组件](VULKAN_BLIT_SCREEN.md)另通过 13 项源码检查、
完整 COFF／PE 比对、13 组／817 次原生请求及独立审查。真实 GPU 执行原版两份
SPIR-V、四个 POSITION 顶点、六个索引及 set0/binding0 采样器，完成纹理绘制和
交换链提交／呈现。自有 RGBA 图像的非对称像素核对包含最近邻采样、负高度视口
行序与目标 alpha 123 保留；交换链图像没有读回。失败路径核对未提交取消、
已提交超时／取消、过期帧令牌和资源退役。该有限配置明确初始化目标颜色，
尚未接入原版 Java framebuffer 的任意已有内容。

新绘制组件已修复失败输出进入资源记录的问题，普通创建／分配／映射调用只有
成功才记录句柄；按规范保留管线与描述符分配的失败 NULL 例外。故障测试明确改写
可未定义的输出，21 个初始化场景及临时 view／readback map 均未触发无效销毁。
该批证据只覆盖绘制组件自己的资源，未扩成其原始下层的失败清理验收。

[基础组件错误输出修复生成器](VULKAN_ERROR_OUTPUT_OWNERSHIP.md)随后以完整来源逆变换
修复生成的 base prefix，保留帧协议和窗口来源。20 项源码检查、完整 COFF／PE
核对、24 组／95 次下层原生请求及独立审查通过。17 个创建序号、映射失败／重试、
图像查询和获取帧错误分别按 API 的有效输出合同注入；成功资源和映射最终归零，
无效销毁／解除映射调用被测试夹具记录并拦截，没有交给驱动。

修复下层与原有 blit_screen 绘制对象另经重新链接，独立通过 13 组／817 次组合
请求，包含原版 SPIR-V 的真实 draw／present、自有图像 RGB、行序和 alpha 123。
复用原绘制及测试对象，没有重新组装；该矩阵与下层 24／95 分别记录。旧 635／644
汇编来源及历史验证保持，后续交付生成链选择修复变体。仍不将有限故障矩阵称为
所有驱动错误或物理设备故障的完整验收。

这些组件未进入当前 366 对象游戏图。原版 Java 渲染与回调根、其余着色器／管线、
完整 resize 与资源包重载、自动启动流程仍未接通，完整客户端和世界尚未启动，
也未验证游戏中的多核或帧率收益。


## 当前帧的汇编录制租约

[VRG1 录制租约](VULKAN_RECORD_GUARD.md)在 ABI2 下层增加 Guard192。
它核对完整 Frame128 并返回当前 command buffer／image 的规范副本，短租约期间
阻止结束、取消、关闭、重连、消息泵与子资源变更。释放读取完整只读凭据，
逐项核对 owner、session、generation、线程、序号和当前帧；不能只凭可在不同
窗口上相同的数字序号释放别人的租约。

21 项源码检查、完整 COFF／PE 与独立机器码审查通过。56 个未改函数及旧36份
unwind 保留，三处声明插入和新增两个叶函数／三个 FRAME 分别核对。
14 组／309 次接口请求通过，含跨 owner／旧序号／旧帧／完整包篡改、重入及
外线程拒绝、计数器耗尽、四线程独立 owner，以及真实隐藏窗口的 acquire、
guard、release、abort、close 和同对象 reopen。合成元数据所有 GPU 分发均被
永久计数夹具拦截，计数为0；真实测试走公有下层并完整关闭自有资源。

新下层与原647D绘制及 helper 对象经四次 LINK 组合，没有重新 ML；原完整
13 组／817 次测试另行通过，含原版 SPIR-V draw/present 和独立图像像素核对。
它与 guard 的14／309矩阵不合并，独立图像读回仍不代表交换链读回。
本轮没有重复基础组件所有失败注入，不将保留源码／机器码当作新故障矩阵计数。

该租约只管理录制权限，自己不录制 draw、不提交。下一步仍需动态资源保活、
每次 draw 的不可变 descriptor、仅录制接口及真实目标 LOAD/alpha 内容证明。
原版 flip 在 swap 前还有 pollEvents/replayQueue，Java 接线需要保留该顺序的
延迟命令协调；不能由 blit 提前提交。实际客户端、回调根与自动启动仍未完成。

## 已验证的当前帧仅录制组件

[汇编 Vulkan 仅录制组件](VULKAN_RECORD_ONLY.md)实现了统一的帧协调器、
不可变纹理来源、逐次绘制凭据和资源退役。协调器从 begin 起持有完整 Guard192，
绘制组件只向该当前帧录制自己的 LOAD pass；结束／提交／呈现由协调器统一执行。
独立显式 seed 以真实 Vulkan 指令建立有限目标内容，blit 路径本身不额外清屏。
这仍需原版 clear、FBO 和事件／渲染队列来源适配，不能直接取代原版调用语义。

18 组源码检查、实际／规范汇编及整份 COFF／PE 对照、独立机器码审查通过。
8 组／190 次真实 GPU 组件调用完成双纹理同帧顺序绘制、一次协调提交／呈现、
descriptor 不变、失败回滚、超时后续接、完整凭据释放重试、上传取消及重叠存储拒绝。
没有读取交换链或独立目标像素，不将旧647的像素结果并入此组件。正式路径源码
重放与实际组装输入逐字节相同，复用对应已验证对象和真实运行证据。

首实现只接受规范交换链目标和自有不可变上传纹理。任意 Java RenderTarget、
同帧渲染生产者、逻辑 FBO、七个其他 UI 着色器、真正的 Java 延迟命令适配、
客户端根引用与自动启动还未闭合；当前373对象初始化镜像没有图形对象。
完整原版窗口、世界及多核／显存收益仍未验证。

## 七个预加载 UI 程序的 SPIR-V 构建

[UI 着色器转换器](VULKAN_UI_SHADER_SOURCE.md)已解析其余七个预加载程序的原版资源、
Class/Code、顶点格式和 uniform 上传来源。它保留全部 main 与 fog helper 运算，
显式生成 std140、locations 和 descriptor bindings；Text 的物理 binding1 仍对应
原逻辑 Sampler2 来源，不把 descriptor 序号当作 Java 纹理槽。

14 个阶段的28次 glslang 编译、集成 SPIRV-Tools、全字节确定性比对及独立结构审查
通过。13组检查包含126个真实模块篡改负例。正式路径生成同样的完整模型及 GLSL，
可复用对应 SPIR-V，无需在游戏运行时加载 GLSL 编译器。

这些是来源与构建证据。原 Java 的矩阵、颜色和 fog 值仍需汇编逐次快照，JSON
默认值不能代替动态状态；纹理保活、七个实际管线、viewport/clip-depth 与原版绘制
调用适配尚未接通。661仅录制组件仍只接受 blit_screen，不自动启用新程序。

## 普通启动中的着色器准备

[Vulkan 启动缓存](VULKAN_STARTUP_CACHE.md)现将上述七个程序的来源重放、SPIR-V
构建与缓存验证接到普通 `play` 内部。首次自动编译，命中时重新核对原始输入、
十四个模块及接口；损坏后保留旧代并重建，并发启动只发布一代完整结果。
这一步不需要账号，也没有增加玩家编译按钮。

该启动阶段仍是构建工具。原版 Java 到汇编 Vulkan 的动态值、纹理、调用和帧协调
接线，以及完整客户端游戏图仍未完成。当前389对象原版入口镜像没有图形对象；
着色器缓存成功不会打开完整游戏门槛，也不算新增游戏画面或性能验证。

## 原版 Java 矩阵值读取

[汇编矩阵读取器](VULKAN_JAVA_MATRIX_READ.md)已从真实隔离堆中的两个客户端
receiver，经原始字段映射取得完整16个binary32值，保留子类布局差异。机器／PE、
原生CPU与独立审查分别通过；它只提供值读取，不完成线程、shader对象登记、
uniform包或原Java绘制调用，也不增加GPU或游戏启动成功声明。

## 原版 Java UI 颜色值读取

[汇编颜色读取器](VULKAN_JAVA_COLOR_READ.md)已按原 `getShaderColor` 与静态初始化
来源核实真实四元素 float 数组，在当前管理堆上读取四个原始 binary32 分量。
六组来源检查、八个拒例、完整 COFF／单对象 PE，以及七组50次原生读取和一次真实
静止回收通过。它与矩阵读取器都只提供 CPU 值读取；原 getter、渲染线程、根登记、
程序／资源代次和实际绘制入口尚待组合接入，当前没有新增 GPU 绘制或游戏启动结论。

## 原版 GUI 必需字段检查

[汇编 uniform 字段检查器](VULKAN_JAVA_UNIFORM_PRESENCE.md)读取真实 gfn 的 b/c/f，
并验证非空值是同堆真实 faz。六组来源检查、九个拒例、完整 COFF／单对象 PE、
六组36次原生读取和一次真实静止回收通过。它返回三个字段的存在位；后续捕获必须
同时核 Context 健康与 mask7，再验证程序／资源、渲染线程和根作用域。
该步骤没有调用原 Java constructor／draw，没有新增 GPU 或游戏启动结论。
