"""Source-qualified Windows java.util.TimeZone native bridge; no JVM runtime."""
from pathlib import Path
import importlib.util,hashlib,re,json
ROOT=Path(__file__).resolve().parents[1]

def load(name,filename):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

A=load('timezone_original_artifacts','original-source-delta.py')
R=load('timezone_original_frames','verify-batch-frames.py')
Z=load('timezone_original_stops','original-diagnostic-retirement-source.py')
require=A.require
KERNEL=ROOT/'native/providers/windows_timezone.asm.inc'
POOL='boom_windows_timezone_pool';SERVICE='boom_provider_windows_timezone_service'
FOREIGN={'GetProcessHeap','HeapAlloc','HeapFree','GetDynamicTimeZoneInformation','GetTimeZoneInformation',
    'GetUserGeoID','GetGeoInfoW','GetUserDefaultLCID','GetLocaleInfoW','RegOpenKeyExW','RegQueryValueExW',
    'RegCloseKey','RegEnumKeyExW','CreateFileW','ReadFile','CloseHandle'}
SPECS=[('getSystemTimeZoneID','(Ljava/lang/String;)Ljava/lang/String;'),('getSystemGMTOffsetID','()Ljava/lang/String;')]

def qualify(sources,trace_source,diagnostics):
    host=sources.lookup('bootstrap','java/util/TimeZone');require(host is not None and host['origin']['source_id']=='jdk:java.base'and not host['origin'].get('generated'),'Original bootstrap TimeZone required')
    raw=sources.raw(host);methods=[]
    for operation,(name,descriptor)in enumerate(SPECS):
        row,=[(uid,m)for uid,m in zip(host['method_ids'],raw.methods)if(m['name'],m['descriptor'])==(name,descriptor)]
        uid,m=row;require(m['access']==0x10a and raw.code(m)is None,'Original private static native TimeZone declaration required')
        trace=f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{host["id"]}\n DWORD 0,{host["id"]}\n QWORD 0\n'
        require(trace_source.count(trace)==1,'Complete current original native Trace row required')
        stub,=[m for m in Z.STUB.finditer(diagnostics)if m[1]=='boom_m'+str(uid)]
        ident=int(stub[2]);require(diagnostics.count(f'boom_diagnostic_row{ident} DWORD {ident},2,{host["id"]},{uid},')==1,'Exact native diagnostic identity/category required')
        methods.append(dict(method=uid,class_id=host['id'],owner=host['name'],name=name,descriptor=descriptor,access=m['access'],class_sha256=host['origin']['sha256'],operation=operation,diagnostic_row=ident,trace_row=trace,code_sha256=None))
    string=sources.lookup('bootstrap','java/lang/String');shape=sources.summary['string_literals']['source_layout'];require(string is not None and shape['class_id']==string['id']and shape['source_sha256']==string['origin']['sha256'],'Original normal String source shape required')
    fields=sources.raw(string).fields;require(any(r['name']=='value'and r['descriptor']=='[B'and r['access']==0x12 for r in fields)and any(r['name']=='coder'and r['descriptor']=='B'and r['access']==0x12 for r in fields),'Original final String value/coder declarations required')
    require(type(shape['value_offset'])is int and type(shape['coder_offset'])is int and sources.summary['properties']['pool_abi']==2,'Source-bound String factory ABI2 required')
    layout_ref=sources.summary['layouts']
    with A.checked(layout_ref).open(encoding='utf8')as stream:
        layout=next((r for line in stream if(r:=json.loads(line))['class_id']==string['id']),None)
    require(layout is not None and layout['diagnostic']is None and layout['source_sha256']==string['origin']['sha256'],'Original exact String layout required')
    for name,descriptor,width,reference in [('value','[B',8,True),('coder','B',1,False)]:
        ordinal,= [i for i,row in enumerate(fields)if(row['name'],row['descriptor'])==(name,descriptor)]
        field,=[r for r in layout['candidate']['fields']if r['member']['owner']==string['id']and r['member']['index']==ordinal]
        require(field['offset']==shape[name+'_offset']and field['storage_bytes']==width and field['reference']==reference,'Original String field offset/width/reference mapping required')
    inputs=[A.artifact(KERNEL),A.artifact(__file__),A.artifact(R.__file__),A.artifact(Z.__file__),layout_ref]
    for cls in(host,string):_,backing=A.original_class(sources.summary,cls);inputs+=backing
    for ref in inputs:A.checked(ref)
    return dict(verified=True,rule='windows_timezone_original_native_v1',methods=methods,source_String_shape=shape,inputs=inputs,source_only=True,Native_executed=False,full_game_ready=False,
        policy=dict(game_execution='assembly_and_Win32_only',mapping_file='actual_java_home/lib/tzmappings',mapping_formats=[3,4],mapping_line_storage_bytes=1024,streaming_file_size_unbounded=True,Unicode_java_home=True,region_then_world_entry_in_original_file_order=True,DST_disabled_uses_base_bias=True,offset_uses_ActiveTimeBias_then_TZI_Bias=True,missing_mapping_uses_original_GMT_offset_fallback=True,unknown_dynamic_timezone_returns_null=True,original_native_all_OOM_and_malformed_mapping_behavior_proven=False,registry_operations_read_only=True,nonmoving_quiescent_GC=True))

def boundary(uid,cid,operation):
    # A normal original native trace frame, with first-error/pending preservation.
    return f'''.code
PUBLIC boom_m{uid}
PUBLIC boom_m{uid}_native
boom_m{uid} PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,160
 .allocstack 160
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 xor edi,edi
 test rbx,rbx
 jz wtz_m{uid}_done
 cmp DWORD PTR [rbx],0
 jne wtz_m{uid}_done
 cmp QWORD PTR [rbx+16],0
 jne wtz_m{uid}_done
 lea rcx,boom_class{cid}
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz wtz_m{uid}_done
 cmp DWORD PTR [rbx],0
 jne wtz_m{uid}_done
 cmp QWORD PTR [rbx+16],0
 jne wtz_m{uid}_done
 cmp DWORD PTR [rbx+12],128
 jae wtz_m{uid}_limit
 inc DWORD PTR [rbx+12]
 mov QWORD PTR [rsp+48],0
 mov DWORD PTR [rsp+96],0
 lea rcx,boom_trace_pool
 lea rdx,[rsp+48]
 lea r8,boom_trace_method{uid}
 mov r9,rbx
 call boom_trace_enter
 test eax,eax
 jnz wtz_m{uid}_leave
 cmp DWORD PTR [rbx],0
 jne wtz_m{uid}_leave
 cmp QWORD PTR [rbx+16],0
 jne wtz_m{uid}_leave
 mov rcx,rbx
 mov rdx,rsi
 call boom_m{uid}_native
 mov rdi,rax
wtz_m{uid}_leave:
 cmp DWORD PTR [rbx],0
 jne wtz_m{uid}_save
 cmp QWORD PTR [rbx+16],0
 je wtz_m{uid}_cleanup
wtz_m{uid}_save:
 mov DWORD PTR [rsp+96],1
 mov rax,QWORD PTR [rbx]
 mov QWORD PTR [rsp+104],rax
 mov rax,QWORD PTR [rbx+8]
 mov QWORD PTR [rsp+112],rax
 mov rax,QWORD PTR [rbx+16]
 mov QWORD PTR [rsp+120],rax
 mov rax,QWORD PTR [rbx+24]
 mov QWORD PTR [rsp+128],rax
wtz_m{uid}_cleanup:
 lea rcx,boom_trace_pool
 lea rdx,[rsp+48]
 mov r8,rbx
 call boom_trace_leave
 cmp DWORD PTR [rsp+96],0
 je wtz_m{uid}_after_restore
 mov rax,QWORD PTR [rsp+104]
 mov QWORD PTR [rbx],rax
 mov rax,QWORD PTR [rsp+112]
 mov QWORD PTR [rbx+8],rax
 mov rax,QWORD PTR [rsp+120]
 mov QWORD PTR [rbx+16],rax
 mov rax,QWORD PTR [rsp+128]
 mov QWORD PTR [rbx+24],rax
wtz_m{uid}_after_restore:
 dec DWORD PTR [rbx+12]
 cmp DWORD PTR [rbx],0
 jne wtz_m{uid}_zero
 cmp QWORD PTR [rbx+16],0
 je wtz_m{uid}_done
wtz_m{uid}_zero:
 xor edi,edi
 jmp wtz_m{uid}_done
wtz_m{uid}_limit:
 mov DWORD PTR [rbx],10
wtz_m{uid}_done:
 mov rax,rdi
 add rsp,160
 pop rdi
 pop rsi
 pop rbx
 ret
boom_m{uid} ENDP
boom_m{uid}_native PROC
 lea r8,{POOL}
 mov r9d,{operation}
 jmp {SERVICE}
boom_m{uid}_native ENDP
'''

def assembly(proof):
    require(proof['verified']and proof['rule']=='windows_timezone_original_native_v1','Original native TimeZone proof required')
    shape=proof['source_String_shape'];data=f'''.const
ALIGN 8
wtz_string_factory DWORD 050524F50h,2,0,0
 QWORD OFFSET boom_heap_ptr,OFFSET boom_java_properties_string_pool,0,0,0
 DWORD 0,0
 QWORD 0,0
 QWORD 0,OFFSET boom_java_property_copy,0,OFFSET boom_java_string_literal
ALIGN 8
PUBLIC {POOL}
{POOL} DWORD 04D5A5457h,1,48,0
 QWORD OFFSET boom_heap_ptr,OFFSET wtz_string_factory,OFFSET boom_layout{shape['class_id']}
 DWORD {shape['value_offset']},{shape['coder_offset']}
'''
    text=data+KERNEL.read_text(encoding='utf8')+'\n'+''.join(boundary(row['method'],row['class_id'],row['operation'])for row in proof['methods'])
    definitions=set(re.findall(r'(?m)^\s*(\w+) (?:PROC|LABEL|DWORD|QWORD|BYTE|WORD|EQU)\b',text))
    symbols=set(re.findall(r'\bboom_\w+\b',text))|FOREIGN;calls=set(re.findall(r'(?m)^\s*(?:call|jmp) (\w+)$',text))
    imports=symbols-definitions
    head='option casemap:none\n'+''.join('EXTERN '+name+':'+('PROC'if name in calls or name in FOREIGN else 'QWORD'if name=='boom_heap_ptr'else'BYTE')+'\n'for name in sorted(imports))
    return head+text+'\nEND\n'
