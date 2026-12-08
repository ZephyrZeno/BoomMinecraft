# 引用字段 CAS 与原版队列

## 实现

`VarHandle` 的签名多态调用现支持同一引用实例字段读写家族的五种比较模式：`compareAndSet`、`weakCompareAndSetPlain`、`weakCompareAndSet`、`weakCompareAndSetAcquire`、`weakCompareAndSetRelease`。

汇编分派按原始 CP、描述符、坐标类型及实际 VarHandle 家族选择**对应的原始静态 Java 方法的汇编产物**，四个参数保持不变。不是把 weak 模式改名映射到另一个 Java 方法，也不是以普通写入代替原子操作。原始 Class 的 Code 核对表明，这些 JDK weak 包装器继续原样调用原有 Unsafe 引用 CAS；实际后端的原子实现保持不变。

本轮重新生成 59 个有来源的调用点，保留原先 46 个调用契约并补入 13 个调用点。五个原始静态目标及四个 Unsafe Java 包装器早已由自研后端翻译，本轮不替换这些 Java Code，不改变 Frame、Java 身份、类加载 epoch 或根表。精确调用的坐标核对和真实类型异常分配路径保留；静态字段、数组／索引、原始类型及其他 VarHandle 家族不因此自动获得支持。

长期实现为 `scripts/varhandle-reference-cas-source.py`、`native-config/varhandle-reference-cas-abi.json` 与 `native/providers/varhandle_reference_cas.asm.inc`。

## 验证

- 三个替换对象完成独立汇编及完整 COFF 对照：两个分派对象与精确移除 13 个已实现停点的诊断对象；诊断 Source 可完整逆向恢复。
- 642 对象镜像完成实际链接、三个变更对象的 COFF／PE 核对及命名重定位闭包验证；另外重新物化保留的入口对象，核对未变的 97 个根区间。没有把全部镜像对象记作本轮新物化。
- 179 项便携／Source 测试通过，其中新增 9 项模式及生成检查；22 项字节码 Source 与 61 项 emitter 测试重新通过。当前编译器回执覆盖实际变更的汇编来源，工具机器字节未改变，旧回执被当前来源检查拒绝。
- 58 个原生场景和 640 次八线程竞争调用通过，覆盖五种模式路由、成功／不匹配／NULL 更新、exact、异常、畸形元数据及 Context 隔离。此处回调为受控汇编 CAS，堆／Class／异常服务为真实汇编；不把这些测试记作完整原始 Java 内存模型或游戏侧多核性能验收。

## 原版实际执行

只读硬件执行观测确认，原版 `ConcurrentLinkedQueue.offer` 的 CP 90 调用已完成 `weakCompareAndSet` 接线并返回 `true`。实际坐标对象不是恰好等于声明类型的队列，而是原始 `StatusLogger$BoundedQueue` 子类（ClassID 52001）。其继承关系、字段布局和字段地址映射重新从原始来源核对；没有为通过观测而修改游戏对象或跳过类型检查。

真实 VarHandle 的接收者／字段 Class、原始 tail 字段 cookie、调用前期望引用及返回后的 tail 引用均匹配。更新后的 tail 等于原始 desired 参数，调用前后完整 Context 相等。本次实际观测只覆盖该 weak 模式调用，不宣称五种模式都在原版启动路径中被观测到。

原版入口再次自然返回：System 阶段为 `111`，Main 仍为 `000`；三个普通代理继续完成定义及初始化，资源清理检查通过。新的首次 kind20 写入位于 `hcd6_define0` 的实际运行时函数范围；Context 中的 UID 47313 是 `Lookup$ClassDefiner.defineClass` 调用者，不是缺失目标身份。该隐藏类请求的实际字节尚待提取和资格核对。

实际错误输出还暴露出虚拟 `java.home/lib/tzdb.dat` 缺失。后续需把原始时区数据纳入自动启动准备，而不是伪造时区规则、忽略文件错误或引入 JVM 回退。

完整原版启动、世界创建、Vulkan 游戏渲染和游戏侧多核／GPU／内存优化仍未完成。回执在本机忽略目录 `.boom/reference-weak-cas-v843-a/`。所有辅助进程隐藏启动，未读取账号或修改现有世界。

后续隐藏类的翻译、定义及未完成范围见[四参数引用 LambdaForm](REFERENCE_BINARY_PROJECTION.md)。
