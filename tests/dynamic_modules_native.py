"""ASM registry transaction fixtures; Java exception adapters remain outside scope."""
import argparse
import ctypes as C
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import threading
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
B=load('dynamic_module_fixture',ROOT/'tests/class_protection_domain_native.py');U,Q,P=B.U,B.Q,B.P;fn,check,artifact=B.fn,B.check,B.artifact
class Fixture(B.Fixture):
    def __init__(self,rt,dll):
        super().__init__(rt,dll)
        C.memset(C.addressof((C.c_ubyte*((128-3)*32)).in_dll(dll,'boom_dynamic_module_records')),0,(128-3)*32)
        C.memset(C.addressof((C.c_ubyte*(128*64)).in_dll(dll,'boom_module_definitions_rows')),0,128*64)
        self.module_layout=(C.c_ubyte*24).in_dll(dll,'fixture_module_layout');self.string_layout=(C.c_ubyte*24).in_dll(dll,'fixture_string_layout')
        records=[(self.pd_layout,12,8,0),(self.other_layout,13,8,0),(self.class_layout,1,24,0),(self.module_layout,9,24,0),(self.string_layout,5,16,0),(self.types[4],4,0,2)]
        self.extra_rows=self.buffer(b''.join(struct.pack('<QQIIQII',C.addressof(layout),C.addressof(self.types[i]),i,kind,size,0 if kind==2 else 1 if i==5 else 3 if i in(1,9)else 0,3 if kind==2 else 0)for layout,i,size,kind in records))
        self.actual_map=(C.c_ubyte*32).in_dll(dll,'boom_runtime_type_map');C.memmove(C.addressof(self.actual_map),struct.pack('<4I2Q',0x52545950,1,len(records),16,C.addressof(self.extra_rows),0),32);self.put64(self.jcls,40,C.addressof(self.actual_map))
        Q.in_dll(dll,'boom_heap_ptr').value=self.heap
        self.modules=(Q*128)();self.module_loaders=(U*128)(*([0xffffffff]*128));self.loaders=(Q*3)(0,self.other,fn(rt,'boom_object_new',P,P,P,P)(self.heap,C.addressof(self.other_layout),C.byref(self.ctx)));self.keep.extend([self.modules,self.module_loaders,self.loaders])
        self.put32(self.jcls,84,3);self.put32(self.jcls,88,128);self.put32(self.jcls,136,16);self.put64(self.jcls,56,C.addressof(self.loaders));self.put64(self.jcls,64,C.addressof(self.modules));self.put64(self.jcls,128,C.addressof(self.module_loaders))
        for i in range(3):self.module_loaders[i]=i
        Q.in_dll(dll,'fixture_platform').value=self.loaders[1];Q.in_dll(dll,'fixture_app').value=self.loaders[2]
        self.pool=C.addressof((C.c_ubyte*112).in_dll(dll,'boom_provider_module_definitions_pool'))
        self.call_native=fn(dll,'fixture_define',P,P,P,P);self.free_native=fn(dll,'fixture_free',U,P)
        self.modules[0]=self.module('java.base',0);self.graph=(C.c_ubyte*(128*64)).in_dll(dll,'boom_module_definitions_rows');self.put32(self.graph,0,1)
    def string(self,text):
        raw=text.encode('utf-16-le');array=fn(self.rt,'boom_array_new',P,P,U,U,P)(self.heap,len(raw),8,C.byref(self.ctx));check(array,'fixture byte[]');C.memmove(array,raw,len(raw));obj=fn(self.rt,'boom_object_new',P,P,P,P)(self.heap,C.addressof(self.string_layout),C.byref(self.ctx));check(obj,'fixture String');Q.from_address(obj).value=array;C.c_ubyte.from_address(obj+12).value=1;return obj
    def module(self,name,loader=2):
        obj=fn(self.rt,'boom_object_new',P,P,P,P)(self.heap,C.addressof(self.module_layout),C.byref(self.ctx));check(obj,'fixture Module');Q.from_address(obj+8).value=self.string(name);Q.from_address(obj+16).value=self.loaders[loader];return obj
    def args(self,module,packages=(),opened=False):
        counts=(Q*1)(len(packages));array=fn(self.rt,'boom_typed_multi_new',P,P,P,P,U,P)(self.heap,C.addressof(counts),C.addressof(self.types[4]),1,C.byref(self.ctx));check(array,'fixture package array')
        for i,name in enumerate(packages):Q.from_address(array+i*8).value=self.string(name)
        return(Q*5)(module,int(opened),0,0,array)
    def define(self,module,packages=(),opened=False,ctx=None):
        args=self.args(module,packages,opened);address=self.call_native(C.byref(ctx or self.ctx),C.addressof(args),self.pool)
        if not address:return dict(status=None,context=(ctx or self.ctx).kind)
        try:
            status=C.c_int32.from_address(address+36).value;kind=U.from_address(address+16).value;length=U.from_address(address+20).value;check(length<=4096,'bounded fixture error');msg=C.string_at(address+83008,length*2).decode('utf-16-le')
            return dict(status=status,error_kind=kind,message=msg,context=(ctx or self.ctx).kind)
        finally:check(self.free_native(address)==1,'foreign scratch cleanup')
    def lookup(self,module,ctx=None):return fn(self.dll,'fixture_lookup',C.c_int32,P,P,P)(C.byref(ctx or self.ctx),module,self.pool)
    def package(self,moduleid,name):return fn(self.dll,'fixture_package',C.c_int32,P,P,U)(C.byref(self.ctx),self.string(name),moduleid)
    def close(self):
        check(Q.in_dll(self.dll,'boom_module_definitions_owned_buffers').value==0,'scratch lease leak');super().close()
def cases(rt,dll):
    results=[]
    def case(name,test):
        f=Fixture(rt,dll)
        try:test(f);results.append(dict(case=name,passed=True))
        finally:f.close()
    def original(f):
        m=f.module('arbitrary.alpha');result=f.define(m,['alpha.api','alpha.internal']);check(result['status']==-1 and f.ctx.kind==0,'valid dynamic definition '+repr(result));i=f.lookup(m);check(i==3 and f.modules[i]==m and f.module_loaders[i]==2,'canonical root and loader');check(f.package(i,'alpha/api')==1 and f.package(i,'alpha.internal')==2,'normalized package identity')
    case('original_Module_oop_canonical_binding_and_packages',original)
    def duplicate(f):
        a,b=f.module('same'),f.module('same');check(f.define(a)['status']==-1,'first');r=f.define(b);check(r['status']==-2 and r['error_kind']==2 and r['message']=='Module same is already defined','duplicate error '+repr(r));check(f.lookup(a)==3 and f.lookup(b)==-1 and not f.modules[4],'duplicate changed publication')
    case('duplicate_name_same_loader_atomic_rejection',duplicate)
    def loaders(f):
        a,b=f.module('same',1),f.module('same',2);check(f.define(a)['status']==f.define(b)['status']==-1,'different loader names');check(f.lookup(a)!=f.lookup(b)and f.module_loaders[f.lookup(a)]==1,'loader identity')
    case('same_name_distinct_loader_namespaces',loaders)
    def invalid(f):
        a=f.module('invalid');r=f.define(a,['bad..package']);check(r['status']==-2 and r['error_kind']==1 and 'bad//package'in r['message']and f.lookup(a)==-1 and not f.modules[3],'invalid syntax published');check(f.define(f.module('after.valid'))['status']==-1,'failed slot not reusable')
    case('invalid_package_before_publication_and_slot_reuse',invalid)
    def conflict(f):
        a,b=f.module('one'),f.module('two');check(f.define(a,['shared.pkg'])['status']==-1,'first package');r=f.define(b,['shared/pkg']);check(r['status']==-2 and r['error_kind']==2 and 'one'in r['message']and f.lookup(b)==-1 and not f.modules[4],'conflict published '+repr(r))
    case('package_owned_by_other_dynamic_module_rejected',conflict)
    def static(f):
        a=f.module('static.conflict',0);r=f.define(a,['java.lang']);check(r['status']==-2 and 'java.base'in r['message']and not f.modules[3],'static package owner ignored')
    case('existing_static_package_owner_preserved',static)
    def prohibited(f):
        a=f.module('prohibited');r=f.define(a,['java.forbidden']);check(r['context']==20 and f.lookup(a)==-1 and not f.modules[3],'prohibited app java package admitted')
    case('prohibited_package_explicit_boundary_without_publication',prohibited)
    def pending(f):
        a=f.module('pending');f.ctx.pending=f.mirrors[1];before=bytes(f.ctx);r=f.define(a);check(r['status']is None and bytes(f.ctx)==before and not f.modules[3],'pending Throwable changed')
    case('pending_Throwable_preserved_without_native_allocation',pending)
    def duplicate_packages(f):
        a=f.module('duplicate.packages');check(f.define(a,['one.pkg','one/pkg'])['status']==-1,'normalized duplicate list');records=(C.c_ubyte*((128-3)*32)).in_dll(dll,'boom_dynamic_module_records');check(U.from_address(C.addressof(records)+12).value==1,'duplicate package entries')
    case('normalized_duplicate_input_packages_share_entry',duplicate_packages)
    def concurrent(f):
        modules=[f.module('race.module')for _ in range(4)];arguments=[f.args(m,['race.pkg'])for m in modules];out=[];errors=[];lock=threading.Lock()
        def work(i):
            try:
                ctx=B.B.Context();ptr=f.call_native(C.byref(ctx),C.addressof(arguments[i]),f.pool);check(ptr and ctx.kind==0,'race context');status=C.c_int32.from_address(ptr+36).value;check(f.free_native(ptr)==1,'race scratch');
                with lock:out.append((i,status))
            except BaseException as e:errors.append(repr(e))
        threads=[threading.Thread(target=work,args=(i,))for i in range(4)]
        for t in threads:t.start()
        for t in threads:t.join(10)
        check(not errors and not any(t.is_alive()for t in threads)and sorted(s for _,s in out)==[-2,-2,-2,-1],'one winner '+repr((out,errors)));winner=next(i for i,s in out if s==-1);check(f.modules[3]==modules[winner]and not f.modules[4],'race roots')
    case('four_thread_duplicate_definition_one_atomic_winner',concurrent)
    def capacity(f):
        modules=[f.module('capacity.'+str(i))for i in range(126)]
        for i,module in enumerate(modules[:-1]):check(f.define(module)['status']==-1 and f.lookup(module)==3+i,'capacity prefix '+str(i))
        before=bytes(f.modules);r=f.define(modules[-1]);check(r['context']==20 and bytes(f.modules)==before and f.lookup(modules[-1])==-1,'capacity overflow published')
    case('bounded_registry_full_preserves_all_original_roots',capacity)
    def package_capacity(f):
        a=f.module('package.capacity');r=f.define(a,['p'+str(i)for i in range(65)]);check(r['context']==20 and not f.modules[3],'oversized package list published');f.ctx.kind=0
        b=f.module('package.valid');check(f.define(b,['p'+str(i)for i in range(64)])['status']==-1 and f.package(3,'p63')==64,'64-package bound')
    case('package_capacity_rejection_and_exact_boundary',package_capacity)
    def opened(f):
        a=f.module('open.module');check(f.define(a,['open.api'],True)['status']==-1,'open definition');i=f.lookup(a);check(U.from_address(C.addressof(f.graph)+i*64+4).value==1,'open flag missing')
    case('open_module_flag_retained_in_shared_graph',opened)
    return results
def main():
    cli=argparse.ArgumentParser(description=__doc__)
    for key in('output','runtime-dll','runtime-library'):cli.add_argument('--'+key,type=Path,required=True)
    a=cli.parse_args();out=a.output.resolve();check(out.is_relative_to(ROOT/'.boom')and not out.exists(),'fresh ignored fixture');out.mkdir()
    parent=(ROOT/'native/providers/module_definitions_normal.asm.inc').read_text();parts=[]
    for name in('jmd_view','jmd_match','jmd_copy','jmd_loader'):
        m=re.search(r'(?ms)^'+name+r' PROC\b.*?^'+name+r' ENDP',parent);check(m,'source helper');parts.append(m[0])
    text='OPTION CASEMAP:NONE\n'+''.join('EXTERN '+n+':PROC\n'for n in('boom_heap_contains','boom_object_check','boom_runtime_row','boom_java_class_bind_module','GetProcessHeap','HeapAlloc','HeapFree','AcquireSRWLockShared','ReleaseSRWLockShared','AcquireSRWLockExclusive','ReleaseSRWLockExclusive'))
    text+='JMD_COUNT EQU 3\nJMD_PACKAGE_COUNT EQU 1\nJMD_MODULE_NAME EQU 8\nJMD_MODULE_LOADER EQU 16\nJMD_STRING_LAYOUT TEXTEQU <fixture_string_layout>\nJMD_STRING_VALUE EQU 0\nJMD_STRING_CODER EQU 12\n'
    text+='''.data
ALIGN 8
PUBLIC fixture_module_layout,fixture_string_layout
fixture_module_layout DWORD 04F424A43h,2
 QWORD 24
 DWORD 3,3
fixture_string_layout DWORD 04F424A43h,2
 QWORD 16
 DWORD 1,3
JMD_LOADER_OWNER DWORD 0,0,2,0
PUBLIC fixture_platform,fixture_app
fixture_platform QWORD 0
fixture_app QWORD 0
.const
base_name WORD 106,97,118,97,46,98,97,115,101
base_package WORD 106,97,118,97,47,108,97,110,103
ALIGN 8
module_keys QWORD OFFSET base_name
 DWORD 9,0,0,1,1,0
 QWORD 0
 DWORD 0,1,1,0,0,0
 QWORD 0
 DWORD 0,2,1,0,0,0
package_keys QWORD OFFSET base_package
 DWORD 9,0
.data?
ALIGN 8
PUBLIC boom_java_class_pool,boom_provider_access_pool,boom_class_protection_domain_pool,boom_runtime_type_map,boom_heap_ptr
boom_java_class_pool BYTE 144 DUP(?)
boom_provider_access_pool BYTE 192 DUP(?)
boom_class_protection_domain_pool BYTE 64 DUP(?)
boom_runtime_type_map BYTE 32 DUP(?)
boom_heap_ptr QWORD ?
PUBLIC boom_module_definitions_rows
boom_module_definitions_rows BYTE 128*64 DUP(?)
PUBLIC boom_module_definitions_owned_buffers
boom_module_definitions_owned_buffers QWORD ?
.data
ALIGN 8
PUBLIC boom_provider_module_definitions_pool
boom_provider_module_definitions_pool DWORD 0444F4D4Ah,1
 QWORD 0,OFFSET boom_java_class_pool,OFFSET boom_module_definitions_rows,OFFSET module_keys,OFFSET package_keys
 DWORD 1,3
 QWORD OFFSET boom_heap_ptr,0,OFFSET boom_runtime_type_map,0,OFFSET fixture_platform,OFFSET fixture_app,OFFSET JMD_LOADER_OWNER
.code
'''+ '\n'.join(parts)+'\n'+(ROOT/'native/providers/dynamic_modules.asm.inc').read_text()
    text+='''
PUBLIC fixture_define,fixture_free,fixture_lookup,fixture_package
fixture_define PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 call boom_dynamic_modules_define
 test rdx,rdx
 jz fixture_define_zero
 mov DWORD PTR [rdx+36],eax
 mov rax,rdx
 jmp fixture_define_done
fixture_define_zero:
 xor eax,eax
fixture_define_done:
 add rsp,40
 ret
fixture_define ENDP
fixture_free PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov r8,rcx
 mov rcx,QWORD PTR [r8]
 xor edx,edx
 call HeapFree
 test eax,eax
 jz fixture_free_done
 lock dec QWORD PTR [boom_module_definitions_owned_buffers]
fixture_free_done:
 add rsp,40
 ret
fixture_free ENDP
fixture_lookup PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,r8
 mov rcx,rdx
 call jdy_lookup
 add rsp,40
 pop rsi
 pop rbx
 ret
fixture_lookup ENDP
fixture_package PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 lea rsi,boom_provider_module_definitions_pool
 mov rcx,rdx
 mov edx,r8d
 call jdy_package
 add rsp,40
 pop rsi
 pop rbx
 ret
fixture_package ENDP
END
'''
    refs=[artifact(p)for p in(__file__,ROOT/'native/providers/module_definitions_normal.asm.inc',ROOT/'native/providers/dynamic_modules.asm.inc',a.runtime_dll,a.runtime_library,B.__file__,B.B.__file__,B.TOOLS/'ml64.exe',B.TOOLS/'link.exe',B.SDK)];(out/'fixture.asm').write_text(text)
    r=subprocess.run([str(B.TOOLS/'ml64.exe'),'/nologo','/c','/Fo'+str(out/'fixture.obj'),str(out/'fixture.asm')],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,timeout=60);(out/'ml64.log').write_bytes(r.stdout);check(r.returncode==0,'ML64 fixture')
    exports=['boom_java_class_pool','boom_provider_access_pool','boom_class_protection_domain_pool','boom_runtime_type_map','boom_heap_ptr','fixture_module_layout','fixture_string_layout','fixture_platform','fixture_app','boom_provider_module_definitions_pool','boom_module_definitions_rows','boom_module_definitions_owned_buffers','boom_dynamic_module_records','fixture_define','fixture_free','fixture_lookup','fixture_package'];dll=out/'dynamic-modules.dll';r=subprocess.run([str(B.TOOLS/'link.exe'),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/DYNAMICBASE','/NXCOMPAT','/BREPRO','/OUT:'+str(dll),str(out/'fixture.obj'),str(a.runtime_library),str(B.SDK),*['/EXPORT:'+n for n in exports]],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,timeout=60);(out/'link.log').write_bytes(r.stdout);check(r.returncode==0,'fixture LINK');shutil.copyfile(a.runtime_dll,out/'boom-runtime.dll')
    with os.add_dll_directory(str(out)):
        rt=C.WinDLL(str(out/'boom-runtime.dll'));native=C.WinDLL(str(dll));result=cases(rt,native)
    check(all(artifact(ref['path'])==ref for ref in refs),'input changed');proof=dict(verified=True,scope='ASM registry transaction/canonical Module root fixtures; not original Module Java constructors, exceptions or Minecraft',case_count=len(result),cases=result,inputs=refs,inputs_before_after_equal=True,DLL=artifact(dll),full_game_ready=False);(out/'verification.json').write_text(json.dumps(proof,indent=2)+'\n');print(json.dumps(dict(verified=True,cases=len(result))))
if __name__=='__main__':main()
