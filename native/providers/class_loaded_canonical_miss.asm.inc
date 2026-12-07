; Enter only after the scalar adapter fully compared the original String
; against every canonical name in its current SourceBook-bound directory.
; A publication cannot introduce a name outside that directory in this epoch.
; The probe still validates loader, heap lifetime and registry binding.
; This is a findLoadedClass0 dictionary miss, not a classpath/resource miss
; and not an exception, loading, definition or initialization operation.
clfl_name_unknown:
 mov rcx,rbx
 mov rdx,QWORD PTR [rsi+16]
 mov r8d,DWORD PTR [rsp+32]
 mov r9d,-1
 call boom_class_loading_probe
 jmp clfl_done
