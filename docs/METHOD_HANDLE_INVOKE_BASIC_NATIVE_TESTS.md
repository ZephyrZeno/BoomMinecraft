# invokeBasic 原生组件回归

`tests/method_handle_invoke_basic_native.py` 使用显式 owner/resolver candidate、verification 和完整夹具 PE 证明。它不编译生产内核，也不启动整图 VM。

已封存范围为 22 组、44 次服务请求与 4 次纯签名调用：零用户参数、引用与 primitive basic 擦除、共享 RMN、REF5/REF7 视图与 fresh `Long(-2)`、旧 Static/Special ABI1、31/32 参数边界、访问拒绝和 speculative 模式、pending/namespace/opaque Context、四个系统线程、初始化和异常构造器中的真实 GC，以及 Basic adapter 进入现有普通 LF frontend 的协议。

所有 managed 字段均由 ASM 夹具初始化。异常 Class/构造器和普通 LF raw entry 是受控协议回调；本测试不证明完整原 Java LambdaForm、原异常消息、编译器 invokeBasic 接线或游戏启动。原声明 UID46746 仅作 provenance，不生成普通 NMTH 行或 Java Code。

长期夹具 `tests/fixtures/mhn_invoke_basic.asm` 与已编译完整夹具源码逐字相同。正常 MH/MT/LF 对象构造复用 `tests/fixtures/mhn_invoke_exact.asm`。测试只从正式 owner/typed 测试模块导入通用夹具，不加载历史实验目录中的代码。

只校验现有产物与封存收据，不重新执行原生测试：

```powershell
python tests/method_handle_invoke_basic_native.py `
  --owner-candidate $OwnerCandidate --owner-verification $OwnerVerification `
  --resolver-candidate $ResolverCandidate --resolver-verification $ResolverVerification `
  --fixture-verification $PrimaryFixtureVerification `
  --fixture-verification $ExtendedFixtureVerification `
  --execution-fixture-verification $ExtendedFixtureVerification `
  --prior-native-verification $PrimaryNativeVerification `
  --prior-native-verification $ExtendedNativeVerification `
  --prior-native-verification $ErrorNativeVerification `
  --validate-inputs-only --output $FreshOutput
```

删除 `--validate-inputs-only` 可运行测试；`--suite primary|extra|errors|all` 选择范围。`--runtime-dll`、`--fixture-dll` 可额外指定并校验实际执行文件。每个场景使用独立 DLL 副本和真实正常堆；建议外层使用 90 秒 owned-process 超时。

输入校验完整比较小 COFF、PE 字节身份、生产对象在实际 LINK 中的唯一归属、两份 ASM 与实际机器源、封存 native 的实际 image/runtime/生产引用及调用数。它不会递归重新校验历史 SourceV、父图或已经更新的正式源码。新增验证只产生新的输出目录，保留原首败及收据。
