"""Controlled normal-heap native fixtures, not original Java reflection execution.

No Java oop fields are written by Python. ASM fixture constructors allocate and
fill the normal objects. Python supplies VM metadata and reads results only.
Use a fresh DLL image per independent fixture: owner.close is terminal.
"""
import ctypes as C
import importlib.util
from pathlib import Path
import struct
import json
import os
import shutil
import argparse
import types
import hashlib

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
T=load('ctor559_fixture_class_primitives',ROOT/'tests/class_protection_domain_native.py')
P,Q,U=T.P,T.Q,T.U
fn,check=T.fn,T.check

class Fixture(T.Fixture):
    def __init__(self,rt,dll):
        super().__init__(rt,dll)
        self.cap=5207
        self.member_layout=(C.c_ubyte*24).in_dll(dll,'fixture_mn_layout')
        self.ctor_layout=(C.c_ubyte*24).in_dll(dll,'boom_layout5205')
        self.rmn_layout=(C.c_ubyte*24).in_dll(dll,'fixture_rmn_layout')
        self.string_layout=self.buffer(struct.pack('<IIQII',0x4f424a43,2,14,1,4))
        self.ie_layout=self.buffer(struct.pack('<IIQII',0x4f424a43,2,16,2,2))
        self.long_layout=self.buffer(struct.pack('<IIQII',0x4f424a43,2,8,0,1))
        self.module_layout=self.buffer(struct.pack('<IIQII',0x4f424a43,2,8,0,1))
        ids=(0,1,2,3,8,9,11,12,13,14,4939,4985,5205,5206)
        self.type_by_id={i:self.buffer(bytes(40))for i in ids}
        for i,t in self.type_by_id.items():
            kind=0 if i==0 else 3 if i==5206 else 1
            parent=0 if i in (0,2)else C.addressof(self.type_by_id[11 if i==12 else 2])
            b=struct.pack('<4I2Q2I',0x54595045,1,kind,1 if i==2 else 0,parent,0,0,0)
            C.memmove(C.addressof(t),b,40)
            ancestors=([11,2]if i==12 else [2]if i not in (0,2,5206)else [])
            if ancestors:
                values=self.buffer(b''.join(struct.pack('<Q',C.addressof(self.type_by_id[a]))for a in ancestors))
                self.put64(t,24,C.addressof(values));self.put32(t,32,len(ancestors))
        rows=[]
        for layout,i,size,refs in [(self.class_layout,1,24,3),(self.other_layout,3,8,0),(self.module_layout,9,8,0),
            (self.member_layout,4939,44,5),(self.ctor_layout,5205,105,12),(self.rmn_layout,4985,0,0),
            (self.string_layout,13,14,1),(self.ie_layout,12,16,2),(self.long_layout,14,8,0)]:
            rows.append(struct.pack('<QQIIQII',C.addressof(layout),C.addressof(self.type_by_id[i]),i,0,size,refs,0))
        rows.append(struct.pack('<QQIIQII',264,C.addressof(self.type_by_id[0]),0,1,0,0,0))
        rows.append(struct.pack('<QQIIQII',C.addressof(self.type_by_id[5206]),C.addressof(self.type_by_id[5206]),5206,2,0,0,3))
        self.rrows=self.buffer(b''.join(rows));self.index_slots=(Q*64)();self.keep.append(self.index_slots)
        self.rmap=self.buffer(struct.pack('<4I3Q2I',0x52545950,2,len(rows),self.cap,C.addressof(self.rrows),0,C.addressof(self.index_slots),63,0))
        check(fn(rt,'boom_runtime_index_prepare',U,P,P)(C.addressof(self.rmap),C.byref(self.ctx))==0,'real RTYP2 index prepare')
        self.class_roots=(Q*self.cap)();self.reverse=(Q*32768)();self.keep += [self.class_roots,self.reverse]
        self.records=self.buffer(b''.join(struct.pack('<Q8IQ',C.addressof(self.type_by_id.get(i,self.type_by_id[0])),0xffffffff,0xffffffff,0,0,1,1,65,0,0)for i in range(self.cap)))
        self.put32(self.jcls,12,self.cap);self.put32(self.jcls,80,16383)
        for off,value in [(16,C.addressof(self.class_roots)),(24,C.addressof(self.records)),(40,C.addressof(self.rmap)),(72,C.addressof(self.reverse)),(112,C.addressof(self.type_by_id[8])),(120,C.addressof(self.type_by_id[9]))]:self.put64(self.jcls,off,value)
        module=fn(rt,'boom_object_new',P,P,P,P)(self.heap,C.addressof(self.module_layout),C.byref(self.ctx));check(module,'normal Module fixture object')
        self.modules[0]=module
        self.holder=fn(rt,'boom_java_class_load',P,P,P,U)(C.byref(self.ctx),C.addressof(self.jcls),2);check(self.holder and self.ctx.kind==0,'actual canonical holder mirror')
        self.class_records=self.buffer(bytes(self.cap*64))
        for i in (2,3):
            self.put32_at(C.addressof(self.class_records)+i*64,0,0xffffffff)
            self.put32_at(C.addressof(self.class_records)+i*64,44,1)
        self.method_ranges=(U*(self.cap*2))();self.method_ranges[4]=100;self.method_ranges[5]=3;self.keep.append(self.method_ranges)
        self.method_facts=(C.c_ubyte*256)();self.keep.append(self.method_facts)
        self.ctor_ranges=(U*(self.cap*4))();self.ctor_ranges[8:12]=(0,2,1,0);self.keep.append(self.ctor_ranges)
        raw_rows=bytearray(160)
        struct.pack_into('<4I',raw_rows,0,2,0,1,0)
        struct.pack_into('<4I',raw_rows,80,2,2,2,1)
        struct.pack_into('<I',raw_rows,116,1)
        self.ctor_rows=self.buffer(bytes(raw_rows))
        self.ctor_pool=(C.c_ubyte*192).in_dll(dll,'boom_provider_constructor_pool');C.memset(C.addressof(self.ctor_pool),0,192)
        for off,value in [(0,0x4e435452),(4,1),(8,self.cap),(12,2),(112,16),(116,80)]:self.put32(self.ctor_pool,off,value)
        for off,value in [(16,C.addressof(self.jcls)),(24,C.addressof(self.cell)),(32,C.addressof(self.ctor_ranges)),(40,C.addressof(self.ctor_rows)),(48,C.addressof(self.ctor_layout))]:self.put64(self.ctor_pool,off,value)
        self.rmn_desc=(C.c_ubyte*64).in_dll(dll,'fixture_rmn_descriptor')
        self.ie_desc=(C.c_ubyte*64).in_dll(dll,'fixture_ie_descriptor')
        self.holder_desc=(C.c_ubyte*64).in_dll(dll,'fixture_holder_descriptor')
        self.long_desc=(C.c_ubyte*64).in_dll(dll,'fixture_long_descriptor')
        self.owner=(C.c_ubyte*128).in_dll(dll,'boom_mhn_method_owner')
        self.opool=(C.c_ubyte*128).in_dll(dll,'boom_mhn_method_owner_pool');C.memset(C.addressof(self.opool),0,128)
        self.owner_records=(C.c_ubyte*524288).in_dll(dll,'boom_mhn_method_records')
        self.owner_roots=(Q*8192).in_dll(dll,'boom_mhn_resolved_method_roots')
        self.epoch=0x1122334455667788
        for off,value in [(0,0x4d485250),(4,1),(8,128),(12,4096),(40,128),(44,8192),(104,256),(108,4985),(112,self.cap)]:self.put32(self.opool,off,value)
        self.nmth=self.buffer(bytes(192))
        for off,value in [(0,0x4e4d5448),(4,1),(8,self.cap),(120,144),(124,16)]:self.put32(self.nmth,off,value)
        for off,value in [(16,C.addressof(self.cell)),(24,C.addressof(self.owner_records)),(32,C.addressof(self.owner_roots)),(48,self.epoch),(64,C.addressof(self.rmn_desc)),(72,C.addressof(self.rmn_layout)),(80,C.addressof(self.jcls)),(88,C.addressof(self.rmap)),(96,C.addressof(self.method_ranges)),(120,C.addressof(self.nmth))]:self.put64(self.opool,off,value)
        # Pool80 has value/coder/hash/zero offsets48/52/56/60 and heap64.
        self.string_pool=self.buffer(bytes(80))
        for off,value in [(0,0x4a534c50),(4,1),(12,1),(48,0),(52,12),(56,8),(60,13)]:self.put32(self.string_pool,off,value)
        self.put64(self.string_pool,40,C.addressof(self.string_layout))
        self.property_pool=self.buffer(bytes(112));self.put32(self.property_pool,4,2)
        for off,value in [(16,C.addressof(self.cell)),(24,C.addressof(self.string_pool)),(104,C.cast(fn(dll,'boom_java_string_literal',P,P,P,U),P).value)]:self.put64(self.property_pool,off,value)
        self.exceptions=self.buffer(struct.pack('<3Q',C.addressof(self.ie_desc),C.addressof(self.ie_layout),C.cast(fn(dll,'fixture_IE_constructor',None,P,P),P).value))
        self.dummy=self.buffer(bytes(64))
        self.put32(self.dummy,0,0x5246484d)
        self.put32(self.dummy,12,self.cap)
        self.pool=(C.c_ubyte*512).in_dll(dll,'boom_mhn_method_pool');C.memset(C.addressof(self.pool),0,512)
        for off,value in [(0,0x4d48524d),(4,1),(8,512),(12,self.cap),(208,self.cap),(212,256),(224,0),(228,8),(232,16),(236,24),(240,32),(244,40),(256,0),(260,8),(264,0),(268,12),(280,2),(284,4985),(304,15),(308,4939),(312,13),(316,264),(320,5206),(324,0)]:self.put32(self.pool,off,value)
        for off in range(16,208,8):self.put64(self.pool,off,C.addressof(self.dummy))
        for off,value in [(16,C.addressof(self.cell)),(24,C.addressof(self.rmap)),(32,C.addressof(self.jcls)),(48,C.addressof(self.owner)),(56,C.addressof(self.opool)),(64,C.addressof(self.nmth)),(72,C.addressof(self.class_records)),(88,C.addressof(self.method_ranges)),(96,C.addressof(self.method_facts)),(112,C.addressof(self.dummy)),(120,C.addressof(self.member_layout)),(128,C.addressof(self.type_by_id[4939])),(136,C.addressof(self.string_layout)),(160,C.addressof(self.rmn_desc)),(168,C.addressof(self.rmn_layout)),(176,C.addressof(self.type_by_id[11])),(184,C.addressof(self.property_pool)),(192,C.addressof(self.exceptions)),(216,C.addressof(self.dummy)),(288,C.addressof(self.long_desc)),(296,C.addressof(self.type_by_id[5206])),(328,C.addressof(self.long_layout))]:self.put64(self.pool,off,value)
        check(fn(dll,'boom_mhn_method_owner_open',U,P,P)(C.addressof(self.owner),C.addressof(self.opool))==0,'real shared owner open')

    @staticmethod
    def put32_at(at,off,val):U.from_address(at+off).value=val
    def string(self,text):
        data=text.encode('utf-16-le');buf=self.buffer(data)
        value=fn(self.rt,'boom_java_property_copy',P,P,P,P,U)(C.byref(self.ctx),C.addressof(self.property_pool),C.addressof(buf),len(data)//2)
        check(value and self.ctx.kind==0,'actual normal String copy');return value
    def new_member(self,name=0,typ=0,resolution=0):
        a=(Q*4)(self.heap,name,typ,resolution)
        value=fn(self.dll,'fixture_new_member',P,P,P)(C.byref(self.ctx),a);check(value and not self.ctx.kind,'normal MemberName fixture');return value
    def new_ctor(self,holder=None,slot=0,mods=1,root=0):
        a=(Q*5)(self.heap,self.holder if holder is None else holder,slot,mods,root)
        value=fn(self.dll,'fixture_new_constructor',P,P,P)(C.byref(self.ctx),a);check(value and not self.ctx.kind,'normal Constructor fixture');return value
    def init(self,member,ctor,ctx=None):
        a=(Q*2)(member,ctor);return fn(self.dll,'boom_mhn_constructor_init_external',P,P,P)(C.byref(ctx or self.ctx),a)
    @staticmethod
    def fields(member):return dict(clazz=Q.from_address(member).value,name=Q.from_address(member+8).value,type=Q.from_address(member+16).value,method=Q.from_address(member+24).value,resolution=Q.from_address(member+32).value,flags=U.from_address(member+40).value)
    def read_record(self,rmn):
        check(fn(self.dll,'boom_mhn_method_owner_enter',U,P)(C.addressof(self.owner))==0,'find admission')
        try:return fn(self.dll,'boom_mhn_method_owner_find',P,P,P)(C.addressof(self.owner),rmn)
        finally:check(fn(self.dll,'boom_mhn_method_owner_leave',U,P)(C.addressof(self.owner))==0,'find release')
    def close(self):
        check(fn(self.dll,'boom_mhn_method_owner_close',U,P)(C.addressof(self.owner))==0,'quiescent original owner close')
        check(not any(self.owner_roots),'all8192 roots cleared')
        super().close()


FIXTURE_ASSEMBLY = '; Native fixture objects only. No original Java ctor/frame execution claim.\nOPTION CASEMAP:NONE\nEXTERN boom_object_new:PROC\n.data\nALIGN 8\nPUBLIC boom_mhn_method_pool\nboom_mhn_method_pool BYTE 512 DUP(0)\nPUBLIC boom_mhn_method_owner_pool\nboom_mhn_method_owner_pool BYTE 128 DUP(0)\nPUBLIC boom_provider_constructor_pool\nboom_provider_constructor_pool BYTE 192 DUP(0)\nPUBLIC boom_java_class_pool\nboom_java_class_pool BYTE 144 DUP(0)\nPUBLIC boom_provider_access_pool\nboom_provider_access_pool BYTE 192 DUP(0)\nPUBLIC boom_class_protection_domain_pool\nboom_class_protection_domain_pool BYTE 64 DUP(0)\nPUBLIC boom_layout5205\nboom_layout5205 DWORD 04F424A43h,2\n QWORD 105\n DWORD 12,15\nPUBLIC fixture_mn_layout\nfixture_mn_layout DWORD 04F424A43h,2\n QWORD 44\n DWORD 5,6\nPUBLIC fixture_rmn_layout\nfixture_rmn_layout DWORD 04F424A43h,2\n QWORD 0\n DWORD 0,0\nPUBLIC fixture_rmn_initializations\nfixture_rmn_initializations DWORD 0\nPUBLIC fixture_holder_initializations\nfixture_holder_initializations DWORD 0\nPUBLIC fixture_callback_failure\nfixture_callback_failure DWORD 0\nALIGN 8\nPUBLIC fixture_rmn_descriptor\nfixture_rmn_descriptor DWORD 0434C4153h,2,0,0\n QWORD OFFSET fixture_rmn_init\n DWORD 4985,0\n QWORD 0,0,0,OFFSET fixture_rmn_failure\nPUBLIC fixture_ie_descriptor\nfixture_ie_descriptor DWORD 0434C4153h,2,0,0\n QWORD 0\n DWORD 12,0\n QWORD 0,0,0,OFFSET fixture_ie_failure\nPUBLIC fixture_holder_descriptor\nfixture_holder_descriptor DWORD 0434C4153h,2,0,0\n QWORD OFFSET fixture_holder_init\n DWORD 2,0\n QWORD 0,0,0,OFFSET fixture_holder_failure\nPUBLIC fixture_long_descriptor\nfixture_long_descriptor DWORD 0434C4153h,2,0,0\n QWORD 0\n DWORD 14,0\n QWORD 0,0,0,OFFSET fixture_long_failure\n.data?\nfixture_rmn_failure QWORD ?\nfixture_ie_failure QWORD ?\nfixture_holder_failure QWORD ?\nfixture_long_failure QWORD ?\n.code\nfixture_rmn_init PROC\n inc DWORD PTR [fixture_rmn_initializations]\n mov eax,DWORD PTR [fixture_callback_failure]\n test eax,eax\n jz fixture_rmn_done\n mov DWORD PTR [rcx],eax\nfixture_rmn_done:\n xor eax,eax\n ret\nfixture_rmn_init ENDP\nfixture_holder_init PROC\n inc DWORD PTR [fixture_holder_initializations]\n xor eax,eax\n ret\nfixture_holder_init ENDP\nPUBLIC fixture_IE_constructor\nfixture_IE_constructor PROC\n mov rax,QWORD PTR [rdx]\n mov rdx,QWORD PTR [rdx+8]\n mov QWORD PTR [rax+8],rdx\n mov DWORD PTR [rcx+4],777\n mov DWORD PTR [rcx+8],888\n xor eax,eax\n ret\nfixture_IE_constructor ENDP\nPUBLIC fixture_new_member\nfixture_new_member PROC FRAME\n push rbx\n .pushreg rbx\n push rsi\n .pushreg rsi\n sub rsp,40\n .allocstack 40\n .endprolog\n mov rbx,rcx\n mov rsi,rdx\n mov rcx,QWORD PTR [rsi]\n lea rdx,fixture_mn_layout\n mov r8,rbx\n call boom_object_new\n test rax,rax\n jz fixture_member_done\n mov rdx,QWORD PTR [rsi+8]\n mov QWORD PTR [rax+8],rdx\n mov rdx,QWORD PTR [rsi+16]\n mov QWORD PTR [rax+16],rdx\n mov rdx,QWORD PTR [rsi+24]\n mov QWORD PTR [rax+32],rdx\nfixture_member_done:\n add rsp,40\n pop rsi\n pop rbx\n ret\nfixture_new_member ENDP\nPUBLIC fixture_new_constructor\nfixture_new_constructor PROC FRAME\n push rbx\n .pushreg rbx\n push rsi\n .pushreg rsi\n sub rsp,40\n .allocstack 40\n .endprolog\n mov rbx,rcx\n mov rsi,rdx\n mov rcx,QWORD PTR [rsi]\n lea rdx,boom_layout5205\n mov r8,rbx\n call boom_object_new\n test rax,rax\n jz fixture_constructor_done\n mov rdx,QWORD PTR [rsi+8]\n mov QWORD PTR [rax+24],rdx\n mov edx,DWORD PTR [rsi+16]\n mov DWORD PTR [rax+96],edx\n mov edx,DWORD PTR [rsi+24]\n mov DWORD PTR [rax+100],edx\n mov rdx,QWORD PTR [rsi+32]\n mov QWORD PTR [rax+88],rdx\nfixture_constructor_done:\n add rsp,40\n pop rsi\n pop rbx\n ret\nfixture_new_constructor ENDP\nEND\n'


def run_cases(rt,make_fixture):
    """Seventeen bounded native cases, using a fresh terminal-owner VM per case."""
    F=types.SimpleNamespace(T=T);results=[]
    def case(name,body):
        fixture=make_fixture()
        try:extra=body(fixture)or{};results.append(dict(case=name,passed=True,**extra))
        finally:fixture.close()
    def basic(f):
        name=f.string('seed');mn=f.new_member(name,f.other,f.other);ctor=f.new_ctor(mods=7)
        f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=123,456,4,0x123456789abcdef0
        before=bytes(f.ctx);f.init(mn,ctor);v=f.fields(mn)
        check(bytes(f.ctx)==before and v['clazz']==f.holder and v['method']and v['flags']==0x07020001,'native fields/canonicalflags/Context')
        check((v['name'],v['type'],v['resolution'])==(name,f.other,f.other),'native overwrote Java-owned fields')
        record=f.read_record(v['method']);check(U.from_address(record+16).value==100 and Q.from_address(record+40).value==C.addressof(f.ctor_rows),'canonical ctor identity/actual RTCN row')
        check(U.in_dll(f.dll,'fixture_rmn_initializations').value==1 and U.in_dll(f.dll,'fixture_holder_initializations').value==0,'RMN init versus holder noinit')
        return dict(flags=hex(v['flags']),record_MethodUID=100,normal_RMN_nonnull=True,Context32_preserved=True,name_type_resolution_preserved=True)
    case('ordinary_slot_flags_RMN_and_Java_owned_fields',basic)
    def canonical(f):
        c=f.new_ctor();c2=f.new_ctor(root=c);a,b=f.new_member(),f.new_member();f.init(a,c);f.init(b,c2)
        check(not f.ctx.kind and f.fields(a)['method']==f.fields(b)['method'],'Constructor copy canonical RMN')
        check(U.from_address(C.addressof(f.owner)+76).value==1,'duplicate canonical record')
    case('two_real_Constructor_copies_share_canonical_RMN',canonical)
    def private(f):
        a=f.new_member();f.init(a,f.new_ctor(slot=2,mods=0));v=f.fields(a)
        check(f.ctx.kind==0 and v['flags']==0x07020002,'private ctor init performs no public access filtering')
        check(U.from_address(f.read_record(v['method'])+16).value==102,'private original declslot UID')
    case('private_ctor_and_signature_unavailable_metadata_only',private)
    def rejected(f,which):
        mn=f.new_member();target=f.new_ctor(slot=1)if which=='slot'else f.other
        before=f.fields(mn);f.init(mn,target)
        check(f.ctx.kind==(7 if which=='slot'else 20)and f.fields(mn)==before,'unsupported/invalid input changed MemberName')
    case('non_ctor_declared_slot_rejected',lambda f:rejected(f,'slot'))
    case('other_target_format_explicitly_unsupported',lambda f:rejected(f,'target'))
    def pending(f,kind):
        mn=f.new_member();ctor=f.new_ctor();pending=fn(rt,'boom_object_new',P,P,P,P)(f.heap,C.addressof(f.ie_layout),C.byref(f.ctx))
        f.ctx.kind=kind;f.ctx.pc=77;f.ctx.method=88;f.ctx.depth=3;f.ctx.pending=pending;f.ctx.opaque=0xfeedface
        before=bytes(f.ctx);fields=f.fields(mn);f.init(mn,ctor)
        check(bytes(f.ctx)==before and f.fields(mn)==fields,'incoming pending Context was modified')
    case('incoming_materialized_pending_Context32_opaque_preserved',lambda f:pending(f,16))
    case('incoming_nonzero_pending_with_kind0_preserved',lambda f:pending(f,0))
    def nulls(f,which):
        mn=f.new_member();ctor=f.new_ctor();f.ctx.pc=43;f.ctx.method=44;f.ctx.depth=2
        f.init(0 if which in('member','both')else mn,0 if which in('target','both')else ctor)
        check(f.ctx.kind==16 and f.ctx.pending and (f.ctx.pc,f.ctx.method,f.ctx.depth)==(43,44,2),'typed IE and original origin')
        text=Q.from_address(f.ctx.pending+8).value;value=Q.from_address(text).value;coder=C.c_ubyte.from_address(text+12).value
        n=Q.from_address(value-16).value;raw=C.string_at(value,n);message=raw.decode('latin1'if coder==0 else'utf-16-le')
        check(message==('target is null'if which=='target'else'mname is null'),'original null error order/message')
        return dict(message=message,typed_InternalError_fixture=True,original_Java_IE_ctor_executed=False)
    for name in ('member','target','both'):case('null_'+name+'_original_error_order',lambda f,n=name:nulls(f,n))
    def failing_rmn(f):
        mn=f.new_member();ctor=f.new_ctor();before=f.fields(mn);U.in_dll(f.dll,'fixture_callback_failure').value=20;f.init(mn,ctor)
        check(f.ctx.kind==20 and f.fields(mn)==before and not any(f.owner_roots),'RMN initializer failure published metadata')
    case('real_Class_ensure_RMN_callback_failure_no_publication',failing_rmn)
    def old_intern(f):
        mn=f.new_member();ctor=f.new_ctor();f.init(mn,ctor);v=f.fields(mn)
        commit=(Q*8)();data=bytearray(64);import struct
        struct.pack_into('<4I6Q',data,0,100,2,0,0x07020001,C.addressof(f.ctor_rows),0,f.holder,v['method'],f.epoch,0)
        C.memmove(C.addressof(commit),bytes(data),64);check(fn(f.dll,'boom_mhn_method_owner_enter',U,P)(C.addressof(f.owner))==0,'old interner admission')
        try:check(fn(f.dll,'boom_mhn_method_owner_intern',U,P,P)(C.addressof(f.owner),commit)==4,'old REF6 entry accepted ctor')
        finally:check(fn(f.dll,'boom_mhn_method_owner_leave',U,P)(C.addressof(f.owner))==0,'old interner release')
    case('old_REF6_interner_still_rejects_RTCN_ctor_commit',old_intern)
    def parallel(f):
        ctor=f.new_ctor();members=[f.new_member()for _ in range(8)];barrier=threading.Barrier(4);errors=[]
        def work(i):
            try:
                ctx=F.T.B.Context();barrier.wait()
                for mn in members[i*2:i*2+2]:f.init(mn,ctor,ctx)
                check(ctx.kind==0,'parallel native Context')
            except BaseException as e:errors.append(repr(e))
        ts=[threading.Thread(target=work,args=(i,))for i in range(4)]
        for t in ts:t.start()
        for t in ts:t.join(5)
        check(not errors and all(not t.is_alive()for t in ts),'four actual OS threads '+repr(errors))
        rmns={f.fields(m)['method']for m in members};check(len(rmns)==1 and 0 not in rmns,'racing canonical RMN')
        check(U.from_address(C.addressof(f.owner)+72).value==0 and U.from_address(C.addressof(f.owner)+76).value==1,'admissions/live count')
        return dict(OS_threads=4,normal_MemberNames=8,canonical_RMN_count=1)
    case('four_OS_threads_canonical_RMN_contention',parallel)
    def commit_guards(f):
        mn=f.new_member();f.init(mn,f.new_ctor());rmn=f.fields(mn)['method'];check(rmn and f.ctx.kind==0,'base ctor init')
        root_snapshot=bytes(f.owner_roots)
        entry=C.cast(fn(f.dll,'boom_mhn_constructor_init_external',P,P,P),P).value
        code=C.string_at(entry,7);check(code[:3]==bytes.fromhex('4c8d05'),'actual wrapper LEA R8 ROM')
        rom_address=entry+7+struct.unpack('<i',code[3:7])[0]
        check(U.from_address(rom_address).value==0x4d484349 and U.from_address(rom_address+8).value==96,'actual source ROM identity')
        check(fn(f.dll,'boom_mhn_method_owner_enter',U,P)(C.addressof(f.owner))==0,'commit guard admission')
        seen=[]
        try:
            for name,overrides,status in [('REF8_flags',{3:0x08020001},4),('forged_CS',{3:0x07120001},4),('wrong_UID',{0:101},4),('misaligned_Row80',{4:C.addressof(f.ctor_rows)+1},4),('past_Row80_bank',{4:C.addressof(f.ctor_rows)+160},4),('source_epoch',{8:f.epoch^1},5)]:
                values=[100,2,0,0x07020001,C.addressof(f.ctor_rows),0,f.holder,rmn,f.epoch,0]
                for key,value in overrides.items():values[key]=value
                raw=struct.pack('<4I6Q',*values);token=C.create_string_buffer(raw,64)
                result=fn(f.dll,'boom_mhn_constructor_owner_intern',U,P,P,P)(C.addressof(f.owner),token,rom_address)
                check(result==status and bytes(f.owner_roots)==root_snapshot,name+' guard/root preservation');seen.append(name)
        finally:check(fn(f.dll,'boom_mhn_method_owner_leave',U,P)(C.addressof(f.owner))==0,'commit guard leave')
        return dict(rejected=seen,all8192_root_cells_preserved=True)
    case('new_ctor_authority_commit_rejects_REF8_CS_UID_rows_and_epoch',commit_guards)
    def closed(f):
        mn=f.new_member();ctor=f.new_ctor();before=f.fields(mn)
        check(fn(f.dll,'boom_mhn_method_owner_close',U,P)(C.addressof(f.owner))==0,'real owner close')
        f.init(mn,ctor);check(f.ctx.kind==20 and f.fields(mn)==before and not any(f.owner_roots),'closed owner admitted/published')
    case('closed_owner_rejects_new_ctor_without_MemberName_write',closed)
    def busy(f):
        first=f.new_member();ctor=f.new_ctor();f.init(first,ctor);check(f.ctx.kind==0,'initial live root')
        snapshot=bytes(f.owner_roots);check(fn(f.dll,'boom_mhn_method_owner_enter',U,P)(C.addressof(f.owner))==0,'live admission')
        try:
            check(fn(f.dll,'boom_mhn_method_owner_close',U,P)(C.addressof(f.owner))==2 and bytes(f.owner_roots)==snapshot,'busy close did not retain real RMN/holder roots')
            mn=f.new_member();before=f.fields(mn);f.init(mn,ctor)
            check(f.ctx.kind==20 and f.fields(mn)==before and bytes(f.owner_roots)==snapshot,'closing owner published new ctor')
        finally:check(fn(f.dll,'boom_mhn_method_owner_leave',U,P)(C.addressof(f.owner))==0,'live admission leave')
    case('real_busy_close_retains_roots_and_blocks_new_init',busy)
    def oom(f):
        mn=f.new_member();ctor=f.new_ctor();before=f.fields(mn);count=0
        new=fn(rt,'boom_object_new',P,P,P,P)
        while new(f.heap,C.addressof(f.rmn_layout),C.byref(f.ctx)):
            count+=1;check(count<100000,'bounded fixture heap exhaustion')
        check(f.ctx.kind==3,'real heap exhaustion status')
        C.memset(C.byref(f.ctx),0,C.sizeof(f.ctx))
        f.init(mn,ctor)
        check(f.ctx.kind==3 and f.fields(mn)==before and not any(f.owner_roots),'OOM published half-initialized metadata')
        check(U.from_address(C.addressof(f.owner)+72).value==0,'OOM leaked owner admission')
        return dict(real_heap_allocations_to_OOM=count,owner_users_after=0)
    case('real_heap_OOM_no_RMN_or_MemberName_publication',oom)
    return results


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-dll',type=Path,required=True)
    parser.add_argument('--fixture-dll',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();out=args.output.resolve()
    check(any(out.is_relative_to(ROOT/name)for name in ('.boom','target','dist')) and not out.exists(),'fresh ignored project output required')
    out.mkdir();shutil.copyfile(args.runtime_dll,out/'boom-runtime.dll')
    refs=[T.artifact(p)for p in (__file__,T.__file__,args.runtime_dll,args.fixture_dll)]
    with os.add_dll_directory(str(out)):
        rt=C.WinDLL(str(out/'boom-runtime.dll'));counter=0
        def make():
            nonlocal counter
            path=out/('fixture-'+str(counter)+'.dll');counter+=1;shutil.copyfile(args.fixture_dll,path)
            return Fixture(rt,C.WinDLL(str(path)))
        result=run_cases(rt,make)
    check(refs==[T.artifact(r['path'])for r in refs],'native test input changed')
    proof=dict(verified=True,scope='controlled normal-oop native ctor init/shared-owner fixtures only; not original Java reflection or callable MH',case_count=len(result),cases=result,inputs=refs,inputs_before_after_equal=True,original_REF6_unchanged=True)
    with (out/'verification.json').open('x',encoding='utf-8')as stream:json.dump(proof,stream,indent=2);stream.write('\n')
    print(json.dumps(dict(verified=True,case_count=len(result))))

if __name__=='__main__':main()
