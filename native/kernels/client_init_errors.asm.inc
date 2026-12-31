; SCEX160/1. The bootstrap class tables and Java calls are bound per image.
.const
ALIGN 8
PUBLIC boom_client_init_pool
boom_client_init_pool DWORD 058454353h,1,160,0
 QWORD OFFSET boom_normal_exception_init_failure,OFFSET boom_normal_exception_class_failed
 QWORD OFFSET boom_heap_ptr,OFFSET boom_runtime_type_map,OFFSET boom_t@THROWABLE@,OFFSET boom_t@ERROR@
 QWORD OFFSET boom_layout@EIIE@,OFFSET boom_class@EIIE@,OFFSET boom_m@WRAP@
 QWORD OFFSET boom_layout@NCDF@,OFFSET boom_class@NCDF@,OFFSET boom_m@MISSING@
 QWORD OFFSET boom_m@INIT_CAUSE@,5 DUP(0)
IF ($ - boom_client_init_pool) NE 160
 .ERR
ENDIF
