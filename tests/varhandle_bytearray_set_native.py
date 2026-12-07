"""Production SET bridge with explicit controlled VM/Java peers.

Tests dispatch and argument preservation, never original Java array stores.
Six additional site records below are controlled ABI fixtures, not admitted
original source sites. Actual original writes require a separate Main observer.
"""
from pathlib import Path
import argparse,ctypes as C,importlib.util,json,struct,subprocess
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('SET_native_source',ROOT/'scripts/varhandle-bytearray-set-source.py');A=F.A
def read(r):return json.loads(A.checked(r).read_bytes())
def peers(m):
    symbols=m['symbols'];families=m['families'];data=['option casemap:none','.data','ALIGN 8','PUBLIC test_state','test_state QWORD 16 DUP(0)','PUBLIC test_throwable','test_throwable BYTE 64 DUP(0)','test_row QWORD 0,0',' DWORD 0,0',' QWORD 0,0','test_heap DWORD 048454150h,1',' BYTE 120 DUP(0)','PUBLIC '+symbols['heap_cell'],symbols['heap_cell']+' QWORD OFFSET test_heap',symbols['runtime_map']+' DWORD 052545950h,2,0,'+str(m['type_capacity']),' BYTE 32 DUP(0)',symbols['class_pool']+' DWORD 04A434C53h,1,0,'+str(m['type_capacity']),' BYTE 128 DUP(0)',symbols['BSPC']+' DWORD 043505342h,1,128,'+str(m['type_capacity']),' QWORD '+str(m['source_epoch'])+','+str(m['namespace_token']),' BYTE 96 DUP(0)']
    data_symbols={symbols[k]for k in('runtime_map','class_pool','BSPC','WMT_class','WMT_layout','Throwable_type')}|{f[k]for f in families for k in('layout','class_symbol')}
    for name in sorted(data_symbols):
        data+=['PUBLIC '+name]
        if name not in{symbols[k]for k in('runtime_map','class_pool','BSPC')}:data+=[name+' BYTE 16 DUP(0)']
    code=['.code', '''PUBLIC boom_heap_contains
boom_heap_contains PROC
 mov eax,1
 ret
boom_heap_contains ENDP
PUBLIC boom_runtime_row
boom_runtime_row PROC
 inc QWORD PTR [test_state]
 cmp DWORD PTR [test_state+100],4
 je test_runtime_fault
 lea rax,test_row
 mov r10d,DWORD PTR [rcx]
 mov DWORD PTR [rax+16],r10d
 mov r10d,DWORD PTR [rcx+4]
 mov DWORD PTR [rax+20],r10d
 ret
test_runtime_fault:
 mov DWORD PTR [r8],7
 xor eax,eax
 ret
boom_runtime_row ENDP
PUBLIC boom_object_check
boom_object_check PROC
 inc QWORD PTR [test_state+56]
 cmp DWORD PTR [test_state+100],5
 jne test_object_good
 mov DWORD PTR [r8],7
 xor eax,eax
 ret
test_object_good:
 mov rax,rcx
 ret
boom_object_check ENDP
PUBLIC boom_class_ensure32
boom_class_ensure32 PROC
 inc QWORD PTR [test_state+8]
 cmp DWORD PTR [test_state+100],1
 jne test_class_good
 mov DWORD PTR [rdx],7
 mov eax,7
 ret
test_class_good:
 xor eax,eax
 ret
boom_class_ensure32 ENDP
PUBLIC boom_object_new
boom_object_new PROC
 inc QWORD PTR [test_state+24]
 cmp DWORD PTR [test_state+100],3
 jne test_new_good
 mov DWORD PTR [r8],3
 xor eax,eax
 ret
test_new_good:
 lea rax,test_throwable
 ret
boom_object_new ENDP
PUBLIC boom_exception_set32
boom_exception_set32 PROC
 inc QWORD PTR [test_state+40]
 mov DWORD PTR [rcx],16
 mov QWORD PTR [rcx+16],rdx
 mov eax,16
 ret
boom_exception_set32 ENDP''']
    for name in sorted({f['exact_field_address']for f in families}):code+=['PUBLIC '+name,name+' PROC',' inc QWORD PTR [test_state+48]',' cmp DWORD PTR [test_state+100],6',' jne '+name+'_good',' mov DWORD PTR [rdx],7',' xor eax,eax',' ret',name+'_good:',' lea rax,[rcx+8]',' ret',name+' ENDP']
    name=symbols['WMT_ctor'];code+=['PUBLIC '+name,name+' PROC',' inc QWORD PTR [test_state+32]',' cmp DWORD PTR [test_state+100],2',' jne test_ctor_good',' mov DWORD PTR [rcx],7','test_ctor_good:',' xor eax,eax',' ret',name+' ENDP']
    for f in families:
        name=f['normal_entry'];code+=['PUBLIC '+name,name+' PROC',' inc QWORD PTR [test_state+16]',' mov DWORD PTR [test_state+96],'+str(f['value_wire'])]
        for index in range(4):code+=[' mov rax,QWORD PTR [rdx+'+str(index*8)+']',' mov QWORD PTR [test_state+'+str(64+index*8)+'],rax']
        code+=[' cmp DWORD PTR [test_state+100],7',' jne '+name+'_pending',' mov DWORD PTR [rcx],7',name+'_pending:',' cmp DWORD PTR [test_state+100],8',' jne '+name+'_return',' mov DWORD PTR [rcx],16',' lea rax,test_throwable',' mov QWORD PTR [rcx+16],rax',name+'_return:',' mov eax,0ABCDEFh',' ret',name+' ENDP']
    return '\n'.join(data+code+['END',''])

def run(args):
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom');out.mkdir();mr=A.artifact(args.machine);machine=read(mr);sr=machine['Source'];source=read(sr);modelref=source['current_SET_model'];m=read(modelref);F.validate_model(m);unit,=[u for u in machine['units']if u['role']=='varhandle-bytearray-plain-set-service'];assert unit['complete_COFF_equal']and A.checked(unit['assembly']).read_text(encoding='utf8')==F.render(m,F.KERNEL.read_text(encoding='utf8'))['service'];asm=out/'peers.asm';asm.write_text(peers(m),encoding='utf8');obj=out/'peers.obj';dll=out/'set.dll';exports=[F.SERVICE,'boom_varhandle_bytearray_set_pool,DATA','boom_varhandle_bytearray_set_sites,DATA','test_state,DATA','test_throwable,DATA'];commands=[[str(args.assembler),'/nologo','/c','/Fo'+str(obj),str(asm)],[str(args.linker),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/OUT:'+str(dll),str(A.checked(unit['object'])),str(obj)]+['/EXPORT:'+n for n in exports]]
    for i,command in enumerate(commands):
        with(out/('tool-'+str(i)+'.log')).open('xb')as log:r=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,timeout=60)
        assert r.returncode==0,i
    lib=C.WinDLL(str(dll));service=getattr(lib,F.SERVICE);service.restype=C.c_uint64;service.argtypes=[C.c_void_p]*4;pool=(C.c_byte*192).in_dll(lib,'boom_varhandle_bytearray_set_pool');sitebank=(C.c_byte*(64*len(m['sites']))).in_dll(lib,'boom_varhandle_bytearray_set_sites');poolptr=C.addressof(pool);sitesptr=C.addressof(sitebank);state=(C.c_uint64*16).in_dll(lib,'test_state');throwable=C.addressof((C.c_byte*64).in_dll(lib,'test_throwable'));rows=[];Q=C.c_uint64
    def context(kind=0,pending=0):return(Q*4)((777<<32)|kind,888+(5<<32),pending,0x123456789abcdef0)
    def receiver(f,exact):return C.create_string_buffer(struct.pack('<IIB7x',f['runtime_class'],0,exact))
    def invoke(f,site,poolarg=poolptr,index=0,value=0,exact=0,fault=0,kind=0,pending=0,argv_null=False,receiver_null=False):
        for i in range(16):state[i]=0
        struct.pack_into('<I',state,100,fault);obj=receiver(f,exact);objptr=0 if receiver_null else C.addressof(obj);argv=(Q*4)(objptr,0x123456780, index&((1<<64)-1),value);c=context(kind,pending);result=service(c,None if argv_null else argv,poolarg,site);assert result==0 and c[3]==0x123456789abcdef0
        return c,list(state),list(argv)
    # Exact production source-site bank: only I and J signatures are admitted.
    for index,row in enumerate(m['sites']):
        for f in m['families']:
            for exact in(0,1):
                c,counters,argv=invoke(f,sitesptr+index*64,exact=exact,value=0xfedcba9876543210,index=-3)
                same=f['value_descriptor']==row['value_descriptor'];expected=0 if same else 16 if exact else 20;assert c[0]&0xffffffff==expected and bool(c[2])==(expected==16)and counters[2]==int(same)
                if same:assert counters[8:12]==argv and counters[12]&0xffffffff==f['value_wire']
                rows.append(dict(group='production_site_shape',source_CP=row['constant'],family=f['value_descriptor'],exact=exact,kind=expected))
    # Additional ABI-only sites exercise every delegated primitive wire. They
    # do not claim new original CPs, Source coverage or actual Java stores.
    controlled_sites=C.create_string_buffer(6*64);controlled_pool=C.create_string_buffer(C.string_at(poolptr,192));struct.pack_into('<I',controlled_pool,12,6);struct.pack_into('<Q',controlled_pool,40,C.addressof(controlled_sites))
    for i,f in enumerate(m['families']):
        raw=bytearray(C.string_at(sitesptr,64));struct.pack_into('<II',raw,24,f['value_type'],f['value_wire']);C.memmove(C.addressof(controlled_sites)+i*64,bytes(raw),64)
        for exact in(0,1):
            for value in(0,0x80000000,0xfff8123456789abc):
                c,counters,argv=invoke(f,C.addressof(controlled_sites)+i*64,C.addressof(controlled_pool),exact=exact,value=value,index=3);assert c[0]==777<<32 and c[1]==888+(5<<32)and c[2]==0 and counters[2]==1 and counters[8:12]==argv and counters[12]&0xffffffff==f['value_wire'];rows.append(dict(group='controlled_primitive_wire',family=f['value_descriptor'],exact=exact,all_four_argv_cells_preserved=True,void_result_zero=True))
    family=next(f for f in m['families']if f['value_descriptor']==m['sites'][0]['value_descriptor'])
    for offset,fmt,value,label in[(0,'I',0,'magic'),(4,'I',2,'ABI'),(8,'I',191,'bytes'),(12,'I',0,'site_count'),(16,'Q',0,'heap_pointer'),(56,'I',0,'dispatch_count'),(60,'I',8,'site_stride'),(64,'I',88,'dispatch_stride'),(68,'I',3,'argv_cells'),(104,'I',1,'type_capacity'),(116,'I',0,'void_type'),(120,'Q',0,'source_epoch'),(128,'Q',0,'namespace'),(144,'Q',1,'reserved')]:
        changed=C.create_string_buffer(C.string_at(poolptr,192));struct.pack_into('<'+fmt,changed,offset,value);c,counters,_=invoke(family,sitesptr,C.addressof(changed));assert c[0]&0xffffffff==7 and counters[2]==0;rows.append(dict(group='invalid_pool',field=label,rejected_before_setter=True))
    for offset,value,label in[(8,184,'opcode'),(32,3,'argv'),(36,m['int_type'],'nonvoid'),(40,1,'reserved')]:
        changed_site=C.create_string_buffer(C.string_at(sitesptr,64));changed_pool=C.create_string_buffer(C.string_at(poolptr,192));struct.pack_into('<I',changed_site,offset,value);struct.pack_into('<I',changed_pool,12,1);struct.pack_into('<Q',changed_pool,40,C.addressof(changed_site));c,counters,_=invoke(family,C.addressof(changed_site),C.addressof(changed_pool));assert c[0]&0xffffffff==7 and counters[2]==0;rows.append(dict(group='invalid_site',field=label,rejected_before_setter=True))
    for pointer in(sitesptr+1,sitesptr+len(m['sites'])*64):
        c,counters,_=invoke(family,pointer);assert c[0]&0xffffffff==7 and counters[2]==0;rows.append(dict(group='invalid_site_pointer',rejected_before_setter=True))
    for flag,expected in((1,7),(4,7),(5,7),(6,7),(7,7),(8,16)):
        c,counters,_=invoke(family,sitesptr,fault=flag);assert c[0]&0xffffffff==expected and bool(c[2])==(expected==16);rows.append(dict(group='controlled_peer_failure',stage=flag,kind=expected))
    mismatch=next(f for f in m['families']if f['value_descriptor']!=family['value_descriptor'])
    for flag,expected in((1,7),(2,7),(3,3)):
        c,counters,_=invoke(mismatch,sitesptr,exact=1,fault=flag);assert c[0]&0xffffffff==expected and c[2]==0 and counters[2]==0;rows.append(dict(group='WMT_construction_failure',stage=flag,kind=expected))
    for options,expected in((dict(argv_null=True),7),(dict(receiver_null=True),4),(dict(kind=11),11),(dict(pending=0x1000),0)):
        c,counters,_=invoke(family,sitesptr,**options);assert c[0]&0xffffffff==expected and c[2]==options.get('pending',0)and counters[2]==0;rows.append(dict(group='preexisting_or_invalid_arguments',kind=expected))
    assert service(None,None,None,None)==0
    inputs=[mr,sr,modelref,unit['assembly'],unit['object'],A.artifact(__file__),A.artifact(F.__file__),A.artifact(F.KERNEL),A.artifact(asm),A.artifact(obj),A.artifact(args.assembler),A.artifact(args.linker)]
    for r in inputs:A.checked(r)
    path=out/'verification.json';value=dict(verified=True,Source=sr,paired_machine=mr,production_service_object=unit['object'],DLL=A.artifact(dll),checks=rows,check_count=len(rows),all_six_primitive_wires_preserved=True,production_sites_not_modified=True,additional_six_site_records_controlled_ABI_fixtures=True,VM_Class_layout_heap_Java_setter_and_exception_peers_controlled=True,original_Java_setters_executed=False,actual_array_stores_claimed=False,original_Main_executed=False,inputs=inputs,inputs_before_after_equal=True,full_game_ready=False);path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,native=A.artifact(path),checks=len(rows))),flush=True)
if __name__=='__main__':
    p=argparse.ArgumentParser()
    for n in('machine','assembler','linker','output'):p.add_argument('--'+n,type=Path,required=True)
    run(p.parse_args())
