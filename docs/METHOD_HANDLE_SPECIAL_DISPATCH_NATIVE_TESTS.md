# 普通 Special 原生组件回归

`tests/method_handle_special_dispatch_native.py` 验证 MIDP128/2 的普通 canonical REF7 路径，使用原有 normal heap、old Record128、NMTH144、真实 MHVR 查询/interner 与 MHCT 原入口目录；新 Basic 和 Special 记录共用原 RootArray。

已封存 25 组、47 次服务请求：实际三引用参数返回 Object，private/final/final-holder 来源，I/J/F/D/V 位模式，原 Static 和 constructor-V 兼容，普通 Special 不初始化 holder、constructor 仍初始化一次，错误 receiver/参数/返回值、pending Context、source index/未提供签名拒绝，真实 GC 与撤根回收，以及四个系统线程。

正常对象字段只由已验证 ASM 夹具写入。Java raw entry 是受控回调，完整原 Java 方法体、原异常消息、ordinary REF5 接收者分派和游戏启动不属于本测试验收。

测试通过显式 candidate、verification、完整 fixture PE 与旧 native 收据绑定实际输入。默认源码 API 是新 `scripts/method-handle-special-dispatch-source.py`；旧 Static/Special v1 API 继续保留。夹具 data-only ASM 与已编译源逐字相等；其独立 COFF reader 保留原符号/aux/relocation/section 全检查，只将 owner 专属 unwind 要求换成精确的无代码、无 relocation、8336 字节全零三 global 合同。

```powershell
python tests/method_handle_special_dispatch_native.py `
  --production-candidate $Candidate --production-verification $Verification `
  --fixture-verification $FixtureVerification `
  --prior-native-verification $SmokeVerification `
  --prior-native-verification $ExtendedVerification `
  --validate-inputs-only --output $FreshOutput
```

删除 `--validate-inputs-only` 后运行原生组件测试；`--suite smoke|extended|all` 选择范围。`--source-api`、`--fixture-assembly`、`--runtime-dll`、`--fixture-dll` 可显式覆盖并严格核对身份。每个场景使用独立 DLL 和正常堆；建议外层 owned-process 超时 90 秒。

只重新验证直接消费的源码、对象、小 PE 和封存 JSON，不递归重放历史 SourceV 或父图，不生成缓存或执行整个 VM。Root 负责提交与整图运行。
