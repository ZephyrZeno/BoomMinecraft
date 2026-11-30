# MethodHandle invoke frontend native tests

`tests/method_handle_invoke_exact_native.py` imports the installed typed intrinsic
fixture, adds normal MH/MT/LF objects, and calls the separately supplied ordinary
LF frontend object. Ordinary RMNs remain in the original owner.

Stage A covers nine groups and 82 frontend calls. Exact-type mismatch returns
unsupported20 before form or target access. Stage B covers twelve groups and 13
frontend calls, including a normal5094 Throwable published by the runtime's
`boom_exception_set32`, real GC inside both error factories, factory failures,
Class initialization failures, real OOM, and two unchanged positive calls.

The ASM fixtures are controlled callbacks with original declared signatures.
They do not execute Java methodType47337, newWrongMethodTypeException46271, Java
exception constructors or message logic. The fixture provides minimal
Throwable assignability, not the full original RuntimeException hierarchy.
These are component results; whole LambdaForm and game startup remain separate.

Pass `--variant A` or `--variant B`, `--production-candidate`,
`--production-verification`, `--fixture-verification`, and a fresh `--output`.
Use `--validate-inputs-only` to validate current direct ASM/COFF/DLL inputs
without native execution. Repeated `--prior-native-verification` options bind
sealed past receipts without replaying old SourceV or parent images. Omit the
validation-only flag for an owned native worker with an external90s timeout.
