# Static signature-polymorphic Void regression

`tests/method_handle_link_static_void_native.py` extends the installed linkStatic
fixture and consumes explicit production candidate/verification, complete DLL
fixture proof, and optional sealed native receipts. The all suite keeps three
previous Object cases (four requests) plus seven Void cases (eight requests).

Void uses the full LIOM-to-V cache key, exact I bits and three user arguments;
the trailing MemberName is control. The actual typed backend ignores a non-oop
RAX sentinel for V. Collector callbacks prove all live references survive and
become reclaimable after finally. Incoming and target pending preserve Context32.
The raw target and initializer are controlled ASM, not original Java execution.

The new helper ASM is in `tests/fixtures/mhn_link_static_void.asm`. Use the same
explicit CLI as the installed Object test; suite accepts smoke, void or all.
Validation-only binds current direct artifacts and historical receipt hashes
without DLL load, native rerun, assembly, Source verification or Guest. A native
run must have an external owned 45-second process timeout.
