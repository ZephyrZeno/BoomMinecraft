"""Project original generated-Class ldc strings onto the existing ASM services.

The separate cache is not a new intern domain: every successful getter passes
through the current global String.intern provider. Both cache cells per value
must be registered before execution. This operation never registers roots or
publishes a Class; callers must qualify/link those obligations separately.
"""
import importlib.util
from pathlib import Path

spec=importlib.util.spec_from_file_location('generated_literal_namespace',
    Path(__file__).with_name('named-generated-class-namespace-source.py'))
N=importlib.util.module_from_spec(spec);spec.loader.exec_module(N)
need=N.need


def project(template,constants,string_source,shape,*,type_id):
    need(type(type_id)is int and 0<=type_id<2**32,'Explicit generated Class type identity required')
    need(template['schema']==1 and template['symbolic_decode_complete']and constants and
         constants==sorted(set(constants)),'Unique ordered original String CP indices required')
    raw=N.I.Source(N.A.checked(template['input']['class_file']).read_bytes())
    source=N.I.Source(N.A.checked(string_source).read_bytes())
    need(raw.name==template['name']and source.name=='java/lang/String'and source.access&0x10 and
         shape['source_sha256']==string_source['digest']['sha256']and type(shape['class_id'])is int,
         'Exact original generated Class and final String source/layout required')
    keys=[('value_offset','value','[B',8),('coder_offset','coder','B',1),
          ('hash_offset','hash','I',4),('hash_is_zero_offset','hashIsZero','Z',1)]
    intervals=[]
    for key,name,descriptor,width in keys:
        fields=[f for f in source.fields if f['name']==name and f['descriptor']==descriptor and not f['access']&8]
        offset=shape[key]
        need(len(fields)==1 and type(offset)is int and offset>=0 and offset%width==0 and
             offset+width<=shape['payload_bytes'],'Original compact String field shape differs')
        intervals.append((offset,offset+width))
    need(shape['value_offset']==0 and all(a[1]<=b[0]for a,b in zip(sorted(intervals),sorted(intervals)[1:])),
         'Nonoverlapping original compact String reference prefix required')
    used=set()
    need(len(raw.methods)==len(template['methods']),'Complete original generated method directory required')
    for declared,method in zip(raw.methods,template['methods']):
        need(all(declared[key]==method[key]for key in('name','descriptor','access')),
             'Original generated method declaration differs')
        code=raw.code(declared);need(code is not None,'Concrete original String user Code required')
        N.I.verify_body(method['body'],code)
        for op in method['body']['instructions']:
            if op['opcode']in(18,19)and isinstance(op['operand'],dict)and'Constant'in op['operand']:
                used.add(op['operand']['Constant'])
    symbolic={r['index']:r['used_symbol']for r in template['constants']}
    values=[];bindings=[]
    for cp in constants:
        need(type(cp)is int and cp in used and 0<cp<len(raw.cp)and raw.cp[cp][0]==8,
             'Requested literal must be an actual ldc/ldc_w String constant')
        units=raw.units(raw.cp[cp][1])
        need(symbolic.get(cp)=={'StringUtf16':units}and len(units)<=65535,
             'Symbolic String must equal the exact original modified-UTF8 constant')
        if units not in values:values.append(units)
        bindings.append(dict(constant=cp,index=values.index(units),utf16_units=units,
            string_type=shape['class_id'],label=f'boom_generated_literal_{type_id}_{cp}'))
    stem=f'boom_generated_strings_{type_id}';roots=f'{stem}_roots';count=len(values)
    text=['option casemap:none\nEXTERN boom_java_string_literal:PROC\nEXTERN boom_java_string_intern:PROC\n',
          f'EXTERN boom_layout{shape["class_id"]}:BYTE\nEXTERN boom_heap_ptr:QWORD\nEXTERN boom_java_string_intern_pool:BYTE\n',
          f'.data?\nALIGN 8\nPUBLIC {roots}\n{roots} QWORD {count*2} DUP(?)\n{stem}_states DWORD {count} DUP(?)\n',
          f'.data\nALIGN 8\n{stem}_pool DWORD 04A534C50h,1,{count},1\n',
          f' QWORD OFFSET {stem}_entries,OFFSET {roots},OFFSET {stem}_states,OFFSET boom_layout{shape["class_id"]}\n',
          ' DWORD '+','.join(str(shape[key])for key,_,_,_ in keys)+'\n QWORD 0\n DWORD 0,0\n',
          f'.const\nALIGN 8\n{stem}_entries LABEL BYTE\n']
    hashes=[]
    for index,units in enumerate(values):
        h=0
        for unit in units:h=(31*h+unit)&0xffffffff
        hashes.append(h)
        text.append(f' QWORD OFFSET {stem}_text{index}\n DWORD {len(units)},0{h:08X}h\n')
    for index,units in enumerate(values):
        text.append(f'ALIGN 2\n{stem}_text{index} LABEL WORD\n')
        for at in range(0,max(1,len(units)),16):text.append(' WORD '+','.join(map(str,units[at:at+16]or[0]))+'\n')
    text.append('.code\n')
    for binding in bindings:
        label=binding['label']
        text.append(f'''PUBLIC {label}
{label} PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 test rbx,rbx
 jz {label}_zero
 cmp DWORD PTR [rbx],0
 jne {label}_zero
 cmp QWORD PTR [rbx+16],0
 jne {label}_zero
 mov rdx,QWORD PTR [boom_heap_ptr]
 test rdx,rdx
 jz {label}_bad
 xor eax,eax
 lock cmpxchg QWORD PTR [{stem}_pool+64],rdx
 je {label}_bound
 cmp rax,rdx
 jne {label}_bad
{label}_bound:
 lea rdx,{stem}_pool
 mov r8d,{binding['index']}
 call boom_java_string_literal
 test rax,rax
 jz {label}_zero
 cmp DWORD PTR [rbx],0
 jne {label}_zero
 cmp QWORD PTR [rbx+16],0
 jne {label}_zero
 mov QWORD PTR [rsp+32],rax
 mov rcx,rbx
 lea rdx,[rsp+32]
 lea r8,boom_java_string_intern_pool
 call boom_java_string_intern
 jmp {label}_done
{label}_bad:
 mov DWORD PTR [rbx],7
{label}_zero:
 xor eax,eax
{label}_done:
 add rsp,48
 pop rbx
 ret
{label} ENDP
''')
    text.append('END\n')
    return ''.join(text),dict(schema='generated_original_String_literals_v1',Classfile=template['input']['class_file'],
        template_key=template['key'],type_id=type_id,bindings=bindings,unique_values=values,java_hashes=hashes,
        root_symbol=roots,root_cells=2*count,states_start_zero=True,heap_binding_atomic_and_same_lifetime=True,
        canonicalization='existing global ASM String.intern, not a private intern table',
        imports=['boom_java_string_literal','boom_java_string_intern',f'boom_layout{shape["class_id"]}',
                 'boom_heap_ptr','boom_java_string_intern_pool'],
        original_String_source=string_source,source_layout=shape,root_registration_required=True,
        roots_registered=False,Class_defined=False,runtime_executed=False,full_game_ready=False)
