# 动态方法的双精度返回值

[上轮服务端实测](JNA_DEFAULT_CONSTRUCTORS.md)在初始化 JNA 的 `VARIANT` 时退出。3 次独立诊断记录了相同的 936 字节动态类 `java/lang/invoke/LambdaForm$DMH`。本轮从这些类文件生成并执行了独立的 Windows x64 机器码，尚未把新模板链接进服务端。

## 翻译与验证

- [动态类校验器](../scripts/derived-lambdaform-special-source.py)逐条检查原始字节码。入口 `invokeSpecial(Object, Object, Object)D` 从第一个参数取得 `MemberName`。调用位置 11 的 `linkToSpecial` 依次接收已有的接收者、用户参数和这个控制参数。位置 14 的 `dreturn` 返回同一结果。
- [编译器](../src/compiler/derived_emit.rs)和[签名校验器](../scripts/method-handle-link-special-double-source.py)要求原始静态声明、明确的接收者和末尾的 `MemberName`。新增的返回类型仅用于这类特殊调用，虚调用和普通静态调用沿用原有规则。
- 一个 `double` 占用两个 JVM 操作数栈槽。返回位置的局部引用为 0、1、2、3，操作数中没有对象引用。各位置的编译器引用表与独立分析一致。
- 候选命名空间为新模板预留 8 个位置，保留先前的 111 个模板和 888 个位置。每处都翻译了原始的 15 字节入口及 12 字节初始化方法。两次翻译结果一致。代码与配套汇编各自独立汇编两次，非调试节、符号及重定位均一致。调试区保存了不同的输出文件名，每对 COFF 对象文件相差 4 字节。

## 实测范围

| 验证 | 结果 |
| --- | --- |
| Rust 编译器相关测试 | 126 项通过 |
| 开发回归，含[特殊调用及签名检查](../tests/special_double.py) | 2,042 项通过 |
| [受控汇编调用](../tests/derived_lambdaform_special_native.py) | 424 项通过 |

受控测试执行实际生成的入口、方法体和初始化代码。汇编测试函数提供待调用的目标和返回值。测试覆盖 11 种 64 位模式，包括正负零、次正规数、无穷和带载荷的 NaN，也检查了异常、调用深度与类数据初始化。真实的 MethodHandle 目标解析和垃圾回收仍需在运行时验证。

下一步要更新服务端的类定义表、方法表和引用表，链接这些新对象，检查栈保护及调用目标，然后用同一无账号入口复测。当前服务端程序仍是上轮版本，尚未完成世界创建或客户端启动。
