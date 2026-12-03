# Original ClassLoader scalar query adapter

`boom_class_loader_find_loaded` implements the scalar lookup boundary of the
original `java.lang.ClassLoader.findLoadedClass0(String):Class` native. It
consumes instance argv `[receiver,name]`, validates an actual compact String,
normalizes dots to slashes, and queries the separate initiating-loader ledger.
It never loads a class, constructs a Class mirror or marks metadata as loaded.

The Source producer reparses the original Class and declarations. It derives
the native method identity and generates its normal instance facade without
hardcoding a method or Class ID into the assembly service. The original Java
wrapper/checkName Code is preserved. Full Context kind and pending QWORD are
checked before service work and after helpers; a first failure is retained.

## Name and loader identity

The adapter reads the original String layout and its real heap byte array.
It supports Latin1 and UTF16 little endian, including embedded NUL. Modified
UTF8 length uses the JDK symbol limit; oversized names return the native null
result. Hash and length select candidates, then every normalized UTF16 unit
must match. A hash alone or an old catalogue row is not a NameID.

The actual receiver must agree with original App/Platform static publication,
ClassLoaders initialization and JCLS roots in the same VM lifetime. Defining
Class source origin does not select the receiver's loader. There is no parent
search, guessed bootstrap receiver or custom-loader fallback. Null names keep
the original JNI short circuit. Direct-native array names and unprovided
custom-loader cases remain explicit unsupported requests.

The linked registry returns only recorded canonical mirrors. An incomplete
empty ledger still reports kind20. The adapter cannot turn that state into a
healthy miss or a query-time archive load.

## Source and machine validation

Original Class4496's 93 declared methods bind the current UID41586 instance
facade. Source checks include 20 rejection cases and a complete inverse of the
facade's full-pending envelope. The reusable build driver's 59 negative cases
cover Source, command plans, output boundaries, runtime provider identity,
import libraries, symbols, frames, and forbidden native/process execution.
Its completed-build verification also has a no-spawn/no-write regression:
`--verify-existing` rechecks the existing checkpoints and returns the original
build receipt without overwriting it. A pinned Source bridge preserves the
old builder bytes when verification logic changes; machine code is not rebuilt.

Root executed exactly four ML invocations: actual/canonical native facade and
actual/canonical service. One DLL links the service and the previously admitted
registry Core object. Full actual PE materialization closes those two objects,
four FRAMEs, four public exports and seven imports (three real runtime helpers
and four SDK SRW functions). The native facade is paired COFF only: its actual
VM Class/Trace/data dependencies have not been linked or executed here.

The current389 registry data was separately generated and assembled twice.
Its 112010 TypeRows, 53589 canonical names, full UTF16 book and three original
G-row maps match all six binary Source witnesses. All 160767 entry cells and
Control start zero, with coverage `[0,0,0]`. This data-only object has no
executable bytes and has not been added to the game image.

| Ignored receipt | SHA256 |
| --- | --- |
| `.boom/classloader-loaded-integration-v712-a/scalar-query-Source-tests-a/verification.json` | `04e21c8f57a535d32977909135625fcb2fe429729b3979292e659bd36dba200a` |
| `.boom/classloader-loaded-integration-v712-a/scalar-component-build-Source-tests-a/verification.json` | `9fd52621ce072dfe7f0bb2e6e513cb25c7dac9b5bf553ccc209e2abfe052bada` |
| `.boom/classloader-loaded-integration-v712-a/scalar-component-build-Source-tests-b/verification.json` | `4e1d749db7f97a1cd1d5083068304db226c06cf745fbe70f750f8a80c8bc9be3` |
| `.boom/classloader-loaded-integration-v712-a/scalar-component-machine-a/build.json` | `6d76c589a05199b5a039c17df6deccffbc5e071c48d7883e12d72ea362d1418d` |
| `.boom/classloader-loaded-integration-v712-a/data-machine-a/verification.json` | `3af87bef8c9c77843cc47d09a684d36b955aebfe1862e859cbb861f2a2e3b805` |

## Actual definition remains the next gate

Source review now identifies an existing original Java route through
BuiltinClassLoader's manifest/package/sealing work, SecureClassLoader's PD
lookup, and ClassLoader preDefine/native1/postDefine. Those fifteen actual
methods are already present in the retained current Code objects. Native
`defineClass1` UID41575 remains diagnostic row107215.

A VM definition must recognize the exact original byte slice, validate actual
loader/module/PD/hierarchy, retain the Class through original addClass, and
atomically publish definition E1 before returning to postDefine. An original
delegation success separately records E2 for its saved actual initiating
loader. Duplicates cannot be swallowed by the Core's idempotent ledger insert.
No SRW lock may be held during Java retention callbacks. The generic byte
recognizer is a prerequisite, not a substitute for these operations.

The current389 original-entry run remains unchanged at native41586; Main has
not begun. A scalar adapter build, empty-ledger error, null-name result or
recognition record is not a completed original class load or game startup.

The later [shared original-JAR acquisition](CLASS_SHARED_ARCHIVE.md) has now
linked the original facade/service into a403-object original-entry image.
Its Source-qualified path performs real Manifest/package/security/definition
work after an internal no-record probe. Actual execution has committed the
Object root and six requested App definitions, including Json/Properties/XML/
Yaml factories, while preserving coverage0. This supersedes the earlier
facade-only machine scope for that bounded image; incomplete/unqualified
requests and full original startup remain unfinished.
