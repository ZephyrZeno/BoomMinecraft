# byte-array-view VarHandle plain get

本组件把有原 Class 来源的 `VarHandle.get([BI)<R>` 共享 CP 前门接到六个原 Java static getter。结果限 `C/S/I/J/F/D`，receiver 限实际 runtime type 为 `VarHandleByteArrayAs{Chars,Shorts,Ints,Longs,Floats,Doubles}$ArrayHandle`；不扩大到其他 access mode、FieldHandle、ByteBuffer view 或 indirect/adapted receiver。

原始来源是 JDK21 `java.base`。`jdk/internal/util/ByteArray` 的六个共享 CP 保留全部九个原 Code/PC：其中 CP34 被 `getInt` 和 `getFloat` 共用，诊断目录里的 UID117846 不能证明本次实际 caller 是 `getFloat`。原 native declaration 是 `VarHandle.get(Object[])Object`，callsite descriptor 才是 `([BI)I` 等六个形状；没有把它当成 MethodHandle 或给 native declaration 伪造 Java Code。

`scripts/varhandle-bytearray-get-source.py` 是纯 Python API，不启动编译器或运行时：

- `sites(caller, bytes, holder, holder_bytes, I=ir, frames=frames)` 从原 Class 提取 plain GET Methodref、签名多态注解、共享 CP 和所有 Code/PC。
- `family(cls, bytes, I=ir)` 投影六个原 package static getter、原 index、Unsafe unaligned 调用、receiver `be` 字段和 F/D bitcast。
- `render(model, fragment)` 生成 site/service 两个完整 MASM TU。调用者提供由当前 namespace、BSPC、RTYP/JCLS、真实布局及 FMAP 得到的 typed model，且必须另外核对原 Class 权威和实际 import owner。输入检查拒绝容量越界、重复 family/site、descriptor/wire/type 不一致、错误原入口或 exact 布局、非法 MASM 符号；这些纯检查不替代当前 namespace 或机器准入。

库没有迁移全图 frontend/CLI。一次性 intake、投影、COFF owner join、ML driver 和图合成工具仍在 `.boom`，不属于这个长期 API。

运行时片段是 `native/providers/varhandle_bytearray_get.asm.inc`。公开 service `boom_varhandle_bytearray_get` 使用 Win64 `RCX=Context32, RDX=argv[3], R8=pool, R9=site`；argv 为真实 `[VarHandle, byte[], intIndex]`。pool 是 VBGP192/1；site64 固定调用方/CP/opcode、GET、coordinate/result type 和 wire；dispatch80 固定真实 receiver type、原 getter entry、layout、exact FMAP 和原 class descriptor。pool 与两表必须是当前 Source 生成的不可变完整产物。返回值是原 Java RAX bits；零是合法结果。调用者同时检查 `Context.kind` 与完整 Q16 pending。

桥依据实际 runtime type 分派，读取 Source 证明的 inherited boolean `exact`。形状匹配时调用原 Java normal entry；exact 形状不匹配时走原 typed WrongMethodTypeException 构造路径。nonexact 形状转换、未知或 indirect receiver 明确返回 Context20，未实现完整 `asType`。原 factory 的 `maybeAdapt` 没有被假定为直达 ArrayHandle。

原 getter 自行做 byte[] cast/null/bounds 和按 receiver `be` 的 Unsafe unaligned 读取；桥不新增 plain-get 对齐限制或第二次 byte swap。原 index 的范围是 `len >= width && 0 <= signedIndex <= len-width`。F/D 保留原 bitcast。新桥入口以及每个 helper/callback 返回边界都检查 kind 和完整 Q16，pending 时保留 Context32，阻止后续副作用；这不扩大旧 Java/Unsafe 嵌套内部的历史合同。未新增 ID、Java Code、持久 OOP root 或 owner 生命周期。

705 已记录的验证范围：Source B 六 site/nine PC、六 family、原模板完整 inverse 和 pending 边界模型；Root 对 site/service 两对真实 ML 共四次成功，完整非调试 COFF pair 相等（V `7cd5641ea584d88bf79421594e8b7b2c4c018cd1f8bfefdb06bf8900191329e4`）。独立 Source 审 `93015613…`、机器审 `e86dc184…`；当前703实际 Code/TYPE/FMAP/import owner receipt `6212681b…`，33 imports 无未知项。新增 API 仅在 render 前做输入校验，当前 typed model 仍输出与这次机器输入完全相同的两份 ASM，7506 字节 runtime fragment 原样保留。

另有 Root 执行的 JVM 开发对照 `reference-root-a/verification.json`（SHA256 `02dfbbb4de45dddee231b7eb8f17a6d1403a0819a7a604327b0edaaf636a243c`）：六 family × 两种字节序，48 value checks、48 bounds/null 拒例以及 F/D raw bits 通过。对应自编源码保存在 `java/reference/ByteArrayViewPlainGetReference.java`，与实测输入逐字节相同。它没有执行这份 ASM，也不计作 Native、游戏或六 family 的 ASM 执行证据。单独的 AOT fixture 仍须沿真实 System123/FLS/factory 构造 VarHandle 与 byte[]，绑定当前图；不得伪造私有 handle、改 Java/Class 状态、装载 EXE 冒充 DLL。

## 实际 388 对象镜像

708 在实际 703 镜像上追加两个 GET 对象并替换一个诊断对象，直接保留385个父对象。namespace仍为 `9cfacdb7…`，类型112009、方法536845、字段195138；未增加 Java ID、额外根段或重新编译入口。元数据角色113、完整根47段、选中根37段／48687单元；原运行时 DLL和工厂保持。三个实际／规范 COFF pair 共六次 ML、一次 LINK 均自然成功。

实际有限导出从64199增至64209。六个旧诊断桩原先只为 COFF PUBLIC，没有 PE EXPORT；新六个 site 与四个 service/table 导出均由真实符号差集计算。旧 row808–813 的六处19字节已改为114字节NOP，移除12个原重定位，其他代码、目录、数据、符号辅助项和原展开信息保持。

实际 PE 准入完整检查三个当前 COFF 的映射字节、命名重定位、权限、BSS和8份展开记录。33个必要 import 关联闭合；原 ByteArray 私有 Code 段经真实 SALC12494、初始化 thunk及其调用边定位，九个原 Code/PC 的调用均精确指向新六个 site。没有重审其余385个对象的全部语义。

严格原版入口自然运行退出86／kind45057，停止行已从810推进到5088，最终报告未再出现808–813。新停止点为原 `PluginCache` Class51185 的 CP150：`loadCacheFiles` UID504728、PC137，需要捕获三引用与两个boolean的 Function Lambda。System第三阶段已返回；Main初始化、调用和返回仍为0，清理flags7／error0／held monitors0，严格资源解析与输入首末一致性通过。

保留的 Context UID507885／PC0不作为实际新caller或首个错误写入位置。此次自然运行不提供逐getter执行标记，不能据此判定先前共享CP34实际来自getInt还是getFloat，也不宣称六个family或INT路径已逐项验收。完整原版、客户端、世界和游戏性能收益仍未完成。

正式路径另通过5组纯Source测试和31个拒例；完整site/service重放与上述实际机器输入逐字节相同。生成API、runtime片段、测试和开发对照分别记数。

| 本地忽略收据 | SHA256 |
| --- | --- |
| `.boom/bytearray-get-integration-v708-a/image-a/build.json` | `505ed8e54f0c3c5fe3cf7f46321260bbcc5d6368d146235388aa398b0bbda62e` |
| `.boom/bytearray-get-component-review-v708-a/review-a.json` | `28022d0a39a3e38e982fb378d785b256d1689ec90a73178fdc9a5766a0162381` |
| `.boom/bytearray-get-actual-graph-review-v708-a/admission-a.json` | `84bfdb9f4bc6ba3e12ae334d1163140ae92abd633dd794480d0bf050dbac2332` |
| `.boom/bytearray-get-integration-v708-a/run-a/execution.json` | `dd1a4ea93ef29c57b0756e465585c271046c6bb18b0f46f368d44325ce57a041` |
| `.boom/bytearray-get-natural-review-v709-a/review-a/review.json` | `5e6d6734fd2368a96d8ad599b568543a7da47318b6e439b99ee78ea751ef5108` |
| `.boom/signature-polymorphic-gap-source-v705-a/formal-tests-a/verification.json` | `1b8c37d292b1cd31dd234d0c685aabed5f6e4b51064b0b312c88f89c9756fcf8` |
