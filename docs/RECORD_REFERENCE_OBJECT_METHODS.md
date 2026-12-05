# 引用组件 record 基本方法的汇编适配

本轮接通 Minecraft Java 版 1.21.1 原 `com/mojang/serialization/codecs/EitherCodec` 的三个 `ObjectMethods.bootstrap` 现场：toString／CP91、hashCode／CP95、equals／CP99。原方法 UID222627、UID222628、UID222629 和原 Java／trace 入口保持，动态现场进入自研来源验证器生成的汇编。

组件验证、完整镜像链接及严格入口检查通过。实际游戏入口进入 `ObjectMethods` 初始化路径后，在新的隐藏类请求处停止，退出70、kind20、诊断行0，Main仍为110。初始化尚未完成，record文本、哈希或比较在游戏中的成功返回均未证明；完整游戏、世界和客户端画面仍未启动。

## 正式实现与当前范围

- [来源契约](../scripts/normal-record-source.py)核对原 Record 属性、最终实例字段、按顺序的REF1直接字段getter、原 bootstrap、全部原 Code／PC 位置和锁定 JDK 实现摘要。
- [汇编生成器](../scripts/normal-record-assembly.py)使用真实字段地址映射、原 Java 引用操作的正常入口，以及已有正常 String 汇编拼接内核。
- [来源测试](../tests/normal_record_source.py)、[原生组件测试](../tests/normal_record_native.py)和[开发JDK对照](../tests/normal_record_jdk.py)分别保留验证范围。

本规则支持最终 Record 子类的非空直接引用组件，单组最多20个，并要求实际字段映射符合引用前缀。当前原 EitherCodec 有两个组件，字段ID98833、98834，偏移0、8。基本类型、空record、更大的拼接分组、非字段getter和动态常量入口尚未接入此规则，继续显式拒绝。

显示名称与字段身份分别保存，字段getter仍按Record属性与声明验证，输出名称取实际bootstrap常量。equals和hashCode忽略显示名称参数；这是 [Java 21 ObjectMethods 契约](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/lang/runtime/ObjectMethods.html)规定的行为。JDK对照包含显示名称改为left／right的独立bootstrap调用。

本轮锁定JDK的默认比较从最后一个组件开始，并保留同一引用、null与不同类型的短路；哈希按声明顺序执行，保留32位乘31加法溢出；文本先读取直接字段，再按声明顺序转换引用。组件访问器覆写不参与字段读取。原生组件和JDK对照分别检查调用顺序、结果与异常路径。

汇编适配使用144字节FRAME，参数副本位于128、136，保留非易失寄存器；每个接受Context的调用后同时检查kind和pending。原Java方法保留已有trace入口，适配器不分配新的Java方法或帧身份。函数与数据导入分别声明为PROC和BYTE，局部分支标签不作为外部符号。

原`Objects.equals`、`Objects.hashCode`和`String.valueOf(Object)`实现已在父镜像中选择编译；本轮通过其正常Java入口调用。`ObjectMethods`的原类初始化仍由正常初始化服务执行。来源字段`original_ObjectMethods_Java_body_executed`专指被展开替代的bootstrap／策略工厂Java方法体；类初始化的执行状态另外报告，本轮已开始初始化但尚未完成。

## 实际构建与验证

| 验证 | 结果与实际范围 |
| --- | --- |
| 来源检查 | 五组、16个拒例；重放getter、原Code位置、JDK策略和全部生成汇编 |
| 原生组件 | 107项；使用实际适配对象及受控汇编Java／堆／类型／拼接伙伴，不执行真实Java引用方法或真实GC |
| 开发JDK | 67项；原EitherCodec方法、原ObjectMethods与独立期望模型对照，覆盖null、短路、逆序比较、溢出、UTF16、null文本、异常及访问器覆写 |
| JDK来源 | 实际加载的ObjectMethods、EitherCodec、String、Objects四个Class摘要与原始契约一致；开发JDK不进入交付路径 |
| 机器构建 | 两组实际／规范COFF比较、4次汇编；只删除三处已提供诊断过程，其余完整过程和所有原诊断行保留 |
| 完整链接 | 463对象；替换1个、加入1个、保留461个；导出仍65270项，汇编运行时DLL保持 |
| 最终PE | 两个改变对象与五个保留观察／根引用依赖完整物化，共7对象；命名重定位闭包、BSS和unwind检查通过 |
| 原版入口 | 自然退出70、kind20、诊断行0、无超时；清理标志7、native error 0、退出后持有monitor为0，System三个阶段完成，Main仍为110 |

Java IDs、原Code选择和根引用目录均未改变。命名空间容量仍为type112153、method537261、field195248、runtime106267。元数据来源角色为177个，可见帧84268条；完整根62段、提供者根52段／50170格、普通静态根29428格，UFST28354行，根快照FRAME1048字节。

## 新的实际停点

对本项目自有进程的只读硬件写观察定位了首次kind20：原`MethodHandles$Lookup$ClassDefiner.defineClass`，UID47313／PC57；实际写入在保留汇编内核`hcd6_define0`中。另对该保留内核做完整COFF到当前PE物化，确认写入指令为`mov DWORD PTR [rbx],eax`，当时eax为20、pending为0。

现场保存了678字节实际生成Class，SHA256为`ac56d91adb47e94fed9bf079cf071d710f735f1d18f8dc93bf1bd5ebf510fca0`。其名称为`java/lang/invoke/LambdaForm$MH`，`invoke(Object)int`的真实字节码为：

```text
aload_0
checkcast java/lang/invoke/BoundMethodHandle$Species_I
getfield java/lang/invoke/BoundMethodHandle$Species_I.argI0:I
ireturn
```

Class另有静态LambdaForm字段`_D_0`，类初始化器通过原`MethodHandles.classData(Class)`取得数据。下一步需为这个实际请求提供完整隐藏类定义与执行支持；当前没有将它改记为已提供，也未跳过ObjectMethods初始化。

观察仅改变自有进程的硬件调试寄存器，未写入Context、Java对象或代码。观察运行与无调试严格运行分别记录，前者不替代后者。

主要回执位于忽略目录`.boom/original-record-object-methods-v756-a`：`source-c`、`machine-c`、`source-tests-a`、`native-tests-a`、`jdk-tests-a`、`image-a`、`PE-a`、`run-a`、`first-kind20-b`、`next-frontier-b.json`和`final-audit-a.json`。早期汇编声明失败的A／B分支保留为历史，不作为当前成功证据。

本轮没有图形对象、世界测试或游戏性能结论。原版完整启动、汇编Vulkan客户端接线、启动器完整闭环及实际多核／GPU／内存优化仍需继续完成。
