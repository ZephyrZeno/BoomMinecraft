"""Ordinary canonical REF7 Special native regressions with explicit artifacts.

Private/final/final-holder method dispatch uses actual MHVR/old RMN/NMTH/MHCT.
Java raw callbacks are controlled ASM; full original Java and whole-game startup
are not established by these component tests. No production code is assembled.
"""
import argparse
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import threading
import time
import traceback
import types
sys.dont_write_bytecode=True
def installed_root():
 for directory in Path(__file__).resolve().parents:
  if (directory/'tests/method_handle_invoke_basic_native.py').is_file()and (directory/'native').is_dir():return directory
 raise RuntimeError('Installed normal Basic fixture/project root not found')
ROOT=installed_root()
def load(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
B=load('special_formal_basic_fixture',ROOT/'tests/method_handle_invoke_basic_native.py')
P,Q,U,fn,check=B.P,B.Q,B.U,B.fn,B.check
FIXTURE_ASSEMBLY=Path(__file__).with_name('fixtures')/'mhn_special_dispatch.asm'

class Fixture(B.Fixture):
 def __init__(self,rt,dll):
  super().__init__(rt,dll)
  self.virtual_pool=(C.c_ubyte*128).in_dll(dll,'boom_mhn_virtual_pool')
  self.virtual_rows=(C.c_ubyte*8192).in_dll(dll,'boom_mhn_virtual_rows')
  self.virtual_selectors=(C.c_ubyte*16).in_dll(dll,'boom_mhn_virtual_selectors')
  self.midp=(C.c_ubyte*128).in_dll(dll,'boom_mhn_intrinsic_dispatch_pool')
  check(U.from_address(C.addressof(self.midp)+4).value==2 and Q.from_address(C.addressof(self.midp)+64).value==C.addressof(self.virtual_pool),'real MIDP128/2 source identity')
  for off,value in ((0,0x5256484d),(4,1),(8,128),(12,256),(64,32),(68,0),(72,16),(76,self.cap),(80,0),(84,0),(88,0),(92,1)):
   self.put32(self.virtual_pool,off,value)
  for off,value in ((16,C.addressof(self.pool)),(24,C.addressof(self.nmth)),(32,C.addressof(self.virtual_rows)),
   (40,C.addressof(self.virtual_selectors)),(48,self.epoch),(56,self.namespace_token)):
   self.put64(self.virtual_pool,off,value)

 def ordinary_target(self,ids=(2,2),result=2,*,mods=2,holder_mods=1,state=1,unavailable=0):
  holder,uid,slot=3,201,1
  self.method_ranges[6:8]=(200,3)
  self.put32_at(C.addressof(self.class_records)+holder*64,4,holder_mods)
  self.method_params=(U*len(ids))(*ids);self.keep.append(self.method_params)
  self.method_row=self.buffer(bytes(144))
  for off,value in ((0,holder),(4,slot),(8,mods),(12,len(ids)),(36,unavailable),(52,result)):self.put32(self.method_row,off,value)
  self.put64(self.method_row,16,C.addressof(self.method_params))
  name=self.buffer('controlledSpecial'.encode('utf-16-le'));self.put64(self.method_row,40,C.addressof(name));self.put32(self.method_row,48,17)
  self.put32(self.nmth,12,1);self.put64(self.nmth,40,C.addressof(self.method_row))
  flags=0x07010000|(mods&0x1dff)
  self.put32(self.virtual_pool,80,1);self.put32(self.virtual_pool,88,1)
  C.memmove(C.addressof(self.virtual_rows)+32*uid,struct.pack('<4Iq2I',uid,holder,slot,flags,-2,1,0),32)
  check(fn(self.dll,'boom_mhn_virtual_source_query',P,P,U,P)(C.addressof(self.virtual_pool),uid,C.addressof(self.method_row))==C.addressof(self.virtual_rows)+32*uid,
   'actual frozen query authorizes ordinary source-canonical REF7/-2')
  self.target_row=self.buffer(struct.pack('<4I2Q',uid,holder,mods&0x1dff,state,self.target_pointer if state==1 else 0,self.target_pointer if state==2 else 0))
  for off,value in ((0,0x5443484d),(4,1),(8,128),(12,1),(56,256),(60,self.cap),(64,32),(68,144),(72,int(state==1)),(76,int(state==2)),(80,int(state==0))):self.put32(self.mhct,off,value)
  for off,value in ((16,self.epoch),(24,self.namespace_token),(32,C.addressof(self.nmth)),(40,C.addressof(self.pool)),(48,C.addressof(self.target_row))):self.put64(self.mhct,off,value)
  mirror=self.mirror(holder);fresh=self.new_rmn()
  commit=self.buffer(struct.pack('<4I6Q',uid,holder,slot,flags,C.addressof(self.method_row),0,mirror,fresh,self.epoch,0))
  check(self.old_enter()==0,'ordinary target publication lease')
  try:check(fn(self.dll,'boom_mhn_virtual_owner_intern',U,P,P,P)(C.addressof(self.owner),C.addressof(commit),C.addressof(self.virtual_pool))==0,'actual canonical ordinary REF7 publication')
  finally:check(self.old_leave()==0,'ordinary target publication finally')
  self.target_member=self.new_member()
  fields=(Q*3)(mirror,Q.from_address(C.addressof(commit)+56).value,flags)
  fn(self.dll,'fixture_fill_target_member',None,P,P)(self.target_member,fields)
  self.put32(self.typed_state,8,len(ids)+1)
  return self.target_member

 def publish_special(self,arguments=(2,2,2,4939),result=2):
  return self.legacy_publish(3,list(arguments),result)

 def call_special(self,record,args,ctx=None):
  values=(Q*len(args))(*args)
  return fn(self.dll,'boom_mhn_intrinsic_dispatch_special',Q,P,P,P)(C.byref(ctx or self.ctx),values,record)

F=types.SimpleNamespace(Fixture=Fixture,B=B,P=P,Q=Q,U=U,fn=fn,check=check)

def run_smoke_cases(rt,make_fixture,*,on_case=None):
 results=[]
 def case(name,body):
  f=make_fixture(name);data=body(f);f.no_leaks();f.ctx.kind=f.ctx.pending=0;f.close()
  row=dict(case=name,verified=True,**data);results.append(row)
  if on_case:on_case(row)
 def ordinary(f):
  member=f.ordinary_target();record=f.publish_special();f.put64(f.typed_state,16,f.other)
  f.ctx.pc=91;f.ctx.method=92;f.ctx.depth=3;f.ctx.opaque=0x1122334455667788;before=bytes(f.ctx)
  result=f.call_special(record,(f.other,f.object_holder,f.holder,member))
  check(result==f.other and bytes(f.ctx)==before,'actual ordinary Special LLLM->L result and full Context32')
  check([Q.from_address(C.addressof(f.typed_state)+64+i*8).value for i in range(3)]==[f.other,f.object_holder,f.holder],
   'receiver and two L parameters preserve declaration order; trailing MN removed')
  check(Q.from_address(C.addressof(f.typed_state)).value==1 and fn(rt,'boom_heap_contains',U,P,P)(f.heap,result)==1,'raw callback executed once and returned real normal oop')
  return dict(requests=1,ordinary_REF7=True,actual_MHVR_source_query=True,controlled_raw_Java_entry=True,original_full_Java_execution_not_claimed=True)
 case('private_ordinary_REF7_LLLM_to_normal_L',ordinary)
 def mixed(f):
  basic=f.member();check(f.resolve(basic)==basic and not f.ctx.kind,'same native bank accepts actual ABI2 invokeBasic')
  member=f.ordinary_target();record=f.publish_special();f.put64(f.typed_state,16,f.other)
  check(f.call_special(record,(f.other,f.object_holder,f.holder,member))==f.other and not f.ctx.kind,'old ABI1 Special executes beside Basic')
  info=f.info(basic);check(info and Q.from_address(info+8).value==basic and C.c_int64.from_address(Q.from_address(info).value).value==-2,'Basic VMInfo survives mixed publication')
  check(U.from_address(C.addressof(f.intrinsic_owner)+68).value==2,'one managed RootArray contains kind3 and kind6 records')
  return dict(requests=3,same_intrinsic_bank_ABI1_and_ABI2=True)
 case('Basic_and_ordinary_Special_share_one_managed_root_array',mixed)
 def static(f):
  member=f.legacy_target();record=f.legacy_publish(2,[24,4939],24);f.put64(f.typed_state,16,0x12345678);args=(Q*2)(0x76543210,member)
  check(fn(f.dll,'boom_mhn_intrinsic_dispatch_static',Q,P,P,P)(C.byref(f.ctx),args,record)==0x12345678 and not f.ctx.kind,'original Static under MIDP2')
  return dict(requests=1,legacy_path=True)
 case('original_Static_still_executes',static)
 def constructor(f):
  member=f.legacy_target(True);record=f.publish_special((2,4939),28)
  check(f.call_special(record,(f.other,member))==0 and not f.ctx.kind and Q.from_address(C.addressof(f.typed_state)+64).value==f.other,
   'constructor keeps existing receiver, void return and original proof path')
  return dict(requests=1,constructor_not_allocated=True)
 case('original_constructor_Special_V_still_executes',constructor)
 return results

def run_extended_cases(rt,make_fixture,*,on_case=None):
 results=[]
 def case(name,body):
  f=make_fixture(name);data=body(f);f.no_leaks();f.ctx.kind=f.ctx.pending=0;f.close()
  row=dict(case=name,verified=True,**data);results.append(row)
  if on_case:on_case(row)
 def counter(f):return Q.from_address(C.addressof(f.typed_state)).value
 def prepared(f,ids=(),result=2,**kw):
  member=f.ordinary_target(ids,result,**kw);record=f.publish_special((2,*ids,4939),result);return member,record

 def final(f,holder=False):
  m,r=prepared(f,mods=1 if holder else 0x11,holder_mods=0x11 if holder else 1);f.put64(f.typed_state,16,f.other)
  check(f.call_special(r,(f.other,m))==f.other and not f.ctx.kind,'actual source-canonical final method/holder REF7')
  return dict(requests=1,final_holder=holder)
 case('public_final_method_is_source_canonical_REF7',lambda f:final(f))
 case('public_method_final_holder_is_source_canonical_REF7',lambda f:final(f,True))

 def primitive(f,result,bits):
  ids=(2,24,25,26,27);m,r=prepared(f,ids,result);f.put64(f.typed_state,16,bits)
  args=(f.other,f.holder,0x80000001,0xfedcba9876543210,0x7fc01234,0x7ff8000012345678,m)
  check(f.call_special(r,args)==(0 if result==28 else bits)and not f.ctx.kind,'ordinary Special basic return bits/void exact')
  check([Q.from_address(C.addressof(f.typed_state)+64+i*8).value for i in range(6)]==list(args[:-1]),'receiver and mixed L/I/J/F/D raw argument order')
  return dict(requests=1,declared_return_type=result,raw_return_bits=bits,void_discard=result==28)
 for name,result,bits in [('I',24,0x80000001),('J',25,0xfedcba9876543210),('F',26,0x7fc01234),('D',27,0x7ff8000012345678),('V',28,0x12345678)]:
  case('ordinary_Special_return_'+name,lambda f,result=result,bits=bits:primitive(f,result,bits))

 def init(f):
  m,r=prepared(f);f.put64(f.typed_state,16,f.other)
  f.put64(f.holder_desc,16,C.cast(fn(f.dll,'fixture_basic_gc_initialize',Q,P),P).value);f.put32(f.state,0,3)
  check(f.call_special(r,(f.other,m))==f.other and not f.ctx.kind,'ordinary invokespecial does not initialize target holder')
  check(U.in_dll(f.dll,'fixture_holder_initializations').value==0 and U.from_address(C.addressof(f.holder_desc)+8).value==0 and U.from_address(C.addressof(f.state)+4).value==0,
   'holder descriptor and trap initializer both untouched')
  return dict(requests=1,target_holder_initialization_count=0)
 case('ordinary_Special_does_not_initialize_holder',init)

 def ctor_init(f):
  m=f.legacy_target(True);r=f.publish_special((2,4939),28)
  check(f.call_special(r,(f.other,m))==0 and not f.ctx.kind,'original constructor executes')
  check(U.in_dll(f.dll,'fixture_holder_initializations').value==1,'constructor keeps original one-time holder initialization')
  return dict(requests=1,target_holder_initialization_count=1)
 case('constructor_keeps_original_holder_initialization',ctor_init)

 def ctor_result(f):
  m=f.legacy_target(True);r=f.publish_special((2,4939),2)
  check(not f.call_special(r,(f.other,m))and f.ctx.kind==20 and counter(f)==0,'constructor cannot reuse new nonvoid method Special capability')
  check(U.in_dll(f.dll,'fixture_holder_initializations').value==0,'mismatched constructor return rejected before holder init')
  return dict(requests=1)
 case('constructor_nonvoid_signature_rejected_before_init',ctor_result)

 def receiver(f):
  m,r=prepared(f);f.put64(f.typed_state,16,f.other)
  check(not f.call_special(r,(0,m))and f.ctx.kind==4 and counter(f)==0,'null ordinary receiver exact builtin4')
  f.ctx.kind=0
  check(not f.call_special(r,(f.object_holder,m))and f.ctx.kind==12 and counter(f)==0,'wrong actual normal receiver blocked before Java')
  return dict(requests=2,null_builtin=4,wrong_type_builtin=12)
 case('null_and_wrong_normal_receiver_never_enter_target',receiver)

 def parameter(f):
  m,r=prepared(f,(3,));f.put64(f.typed_state,16,f.other)
  check(not f.call_special(r,(f.other,f.object_holder,m))and f.ctx.kind==12 and counter(f)==0,'basic L erasure does not drop original declared argument type')
  f.ctx.kind=0
  check(f.call_special(r,(f.other,0,m))==f.other and not f.ctx.kind and counter(f)==1,'null ordinary reference parameter is legal')
  return dict(requests=2)
 case('original_declared_reference_parameter_checked_after_erasure',parameter)

 def result_type(f):
  m,r=prepared(f,result=13);f.put64(f.typed_state,16,f.other)
  check(not f.call_special(r,(f.other,m))and f.ctx.kind==12 and counter(f)==1,'wrong declared String result blocked after actual call')
  f.ctx.kind=0;f.put64(f.typed_state,16,0)
  check(not f.call_special(r,(f.other,m))and not f.ctx.kind and counter(f)==2,'null reference result is legal')
  return dict(requests=2)
 case('declared_reference_return_checked_and_null_accepted',result_type)

 def nonheap(f):
  m,r=prepared(f);f.put64(f.typed_state,16,0x12345678)
  check(not f.call_special(r,(f.other,m))and f.ctx.kind==7 and counter(f)==1,'unmanaged reference result rejected')
  return dict(requests=1)
 case('unmanaged_reference_return_rejected',nonheap)

 def source(f):
  m,r=prepared(f);f.put64(f.typed_state,16,f.other);at=C.addressof(f.virtual_rows)+201*32
  f.put64_at(at,16,0)
  try:check(not f.call_special(r,(f.other,m))and f.ctx.kind==20 and counter(f)==0,'canonical REF7 requires actual source index-2')
  finally:f.put64_at(at,16,0xfffffffffffffffe)
  return dict(requests=1)
 case('wrong_source_vmindex_cannot_authorize_ordinary_Special',source)

 def unavailable(f):
  m,r=prepared(f,unavailable=1)
  check(not f.call_special(r,(f.other,m))and f.ctx.kind==20 and counter(f)==0,'signature-unavailable original method remains unsupported')
  return dict(requests=1)
 case('source_signature_unavailable_not_called',unavailable)

 def intrinsic(f):
  basic=f.member();check(f.resolve(basic)==basic and not f.ctx.kind,'real intrinsic basic record')
  r=f.publish_special((2,4939),2)
  check(not f.call_special(r,(f.other,basic))and f.ctx.kind==20 and counter(f)==0,'signature-specific RMN is not ordinary original NMTH')
  return dict(requests=2)
 case('intrinsic_RMN_cannot_be_reinterpreted_as_ordinary_method',intrinsic)

 def callback_pending(f):
  m,r=prepared(f);f.put32(f.typed_state,12,1)
  expected=struct.pack('<4I2Q',16,151,152,7,f.other,0x8877665544332211)
  C.memmove(C.addressof(f.typed_state)+320,expected,32)
  check(not f.call_special(r,(f.other,m))and bytes(f.ctx)==expected and counter(f)==1,'actual callback pending/opaque Context32 kept exactly')
  return dict(requests=1,pending_Context32_exact=True)
 case('callback_pending_preserves_all_Context_and_finally',callback_pending)

 def incoming(f):
  m,r=prepared(f);f.ctx.kind=16;f.ctx.pending=f.other;f.ctx.pc=111;f.ctx.method=112;f.ctx.depth=7;f.ctx.opaque=0x1122334455667788;before=bytes(f.ctx)
  check(not f.call_special(r,(f.other,m))and bytes(f.ctx)==before and counter(f)==0,'incoming pending never executes Java or overwrites Context')
  return dict(requests=1)
 case('incoming_pending_opaque_Context_never_consumed',incoming)

 def gc(f):
  m,r=prepared(f,(2,2));f.put32(f.typed_state,12,2);f.put64(f.typed_state,16,f.other);f.put64(f.typed_state,40,f.other)
  freed=[]
  for _ in range(2):
   check(f.call_special(r,(f.other,f.object_holder,f.holder,m))==f.other and not f.ctx.kind,'ordinary Special result/args survive real callback GC')
   check(U.from_address(C.addressof(f.typed_state)+48).value==1 and U.from_address(C.addressof(f.typed_state)+60).value>=12,'actual receiver/parameters/MN/result tokens registered')
   freed.append(Q.from_address(C.addressof(f.typed_state)+32).value);check(freed[-1]!=0xffffffffffffffff,'normal collector success')
  count=fn(rt,'boom_heap_collect',Q,P,P,U)(f.heap,C.addressof(f.owner_roots),8192)
  check(count!=0xffffffffffffffff and fn(rt,'boom_heap_contains',U,P,P)(f.heap,f.other)==0,'after finally release, receiver can be collected without stack root assumption')
  return dict(requests=2,real_callback_collections=freed,withdrawn_roots_freed=count,temporary_native_stack_not_a_root=True)
 case('ordinary_Special_GC_roots_and_withdrawal_counterproof',gc)

 def threads(f):
  m,r=prepared(f,(2,2));f.put64(f.typed_state,16,f.other);barrier=threading.Barrier(4);errors=[];ids=[];lock=threading.Lock()
  def worker():
   try:
    ctx=type(f.ctx)();ctx.pc=51;ctx.method=52;ctx.depth=3;before=bytes(ctx);barrier.wait(timeout=10)
    for _ in range(4):check(f.call_special(r,(f.other,f.object_holder,f.holder,m),ctx=ctx)==f.other and bytes(ctx)==before,'parallel actual ordinary Special')
    with lock:ids.append(threading.get_native_id())
   except BaseException as error:
    with lock:errors.append(repr(error))
  active=[threading.Thread(target=worker)for _ in range(4)]
  for thread in active:thread.start()
  for thread in active:thread.join(15)
  check(not errors and not any(t.is_alive()for t in active)and len(set(ids))==4,'four actual OS workers finish '+repr(errors))
  return dict(requests=16,OS_thread_ids=ids)
 case('four_OS_threads_share_ordinary_Special_record',threads)
 return results

def normalized_fixture_coff(path):
    """Seal execution bytes, flags, full symbols and normalized relocation targets.

    This reader streams private metadata symbols instead of retaining millions
    of Python dictionaries for the original method table. Only assembler file
    names/debug sections and physical table offsets/timestamp are excluded.
    """
    raw=Path(path).read_bytes();check(len(raw)>=20,'Truncated owner COFF')
    machine,count,_,symbol_at,symbol_count,optional,characteristics=struct.unpack_from('<HHIIIHH',raw)
    check(machine==0x8664 and count>0 and optional==0 and 20+count*40<=symbol_at and
        symbol_at+18*symbol_count+4<=len(raw),'Invalid AMD64 owner COFF header')
    strings=symbol_at+18*symbol_count;string_size=struct.unpack_from('<I',raw,strings)[0]
    check(string_size>=4 and strings+string_size==len(raw),'Invalid owner COFF string table')
    sections={};by_id={};allowed={'.text','.text$mn','.data','.bss','.rdata','.pdata','.xdata','.debug$S'}
    for ident in range(1,count+1):
        at=20+(ident-1)*40;name=raw[at:at+8].rstrip(b'\0').decode('ascii')
        virtual_size,virtual_address,size,data,reloc,line,nrel,nline,flags=struct.unpack_from('<IIIIIIHHI',raw,at+8)
        check(name in allowed and name not in sections and virtual_size==virtual_address==line==nline==0,
            'Unexpected owner COFF section/line metadata')
        check((name=='.bss' and data==0) or (size==0 and data==0) or 20+count*40<=data and data+size<=symbol_at,
            'Owner COFF section bytes escape their range')
        if flags&0x01000000:
            check(nrel==65535 and reloc+10<=symbol_at,'Invalid methods relocation overflow')
            total,si,kind=struct.unpack_from('<IIH',raw,reloc)
            check(total>65535 and si==kind==0,'Invalid methods relocation sentinel');nrel=total-1;reloc+=10
        check(not nrel or 20+count*40<=reloc and reloc+10*nrel<=symbol_at,'Invalid methods relocation range')
        row=dict(name=name,size=size,data=data,reloc=reloc,nrel=nrel,flags=flags&~0x01000000)
        sections[name]=row;by_id[ident]=row
    primaries=bytearray(symbol_count);symbol_hash=hashlib.sha256();defined_symbols=0;exports=set();imports=set()
    def symbol(index):
        check(index<symbol_count,'COFF relocation target is outside the actual symbol table')
        at=symbol_at+18*index;name=raw[at:at+8]
        if name[:4]==b'\0'*4:
            offset=struct.unpack_from('<I',name,4)[0];check(4<=offset<string_size,'Invalid owner COFF name offset')
            end=raw.find(b'\0',strings+offset,strings+string_size);check(end>=0,'Unterminated owner COFF name')
            name=raw[strings+offset:end]
        else:name=name.rstrip(b'\0')
        value,section,kind,storage,aux=struct.unpack_from('<IhHBB',raw,at+8)
        check(section<=count and index+aux<symbol_count,'Invalid owner COFF symbol record')
        return (name.decode('ascii'),value,by_id[section]['name'] if section>0 else section,kind,storage),aux
    index=0
    while index<symbol_count:
        row,aux=symbol(index);primaries[index]=1
        if row[4]==2:
            if isinstance(row[2],str):exports.add(row[0])
            elif row[2]==0:imports.add(row[0])
            else:raise ValueError('External absolute owner symbol is forbidden')
        if row[4]!=103 and row[2]!='.debug$S':
            aux_bytes=raw[symbol_at+(index+1)*18:symbol_at+(index+1+aux)*18]
            symbol_hash.update(json.dumps((row,aux_bytes.hex()),separators=(',',':')).encode()+b'\n');defined_symbols+=1
        index+=aux+1
    result={}
    widths={1:8,2:4,3:4,4:4,5:4,6:4,7:4,8:4,9:4,10:2,11:4}
    for name,section in sections.items():
        if name=='.debug$S':continue
        data=raw[section['data']:section['data']+section['size']] if name!='.bss' else b''
        digest=hashlib.sha256();previous=-1
        for i in range(section['nrel']):
            offset,index,kind=struct.unpack_from('<IIH',raw,section['reloc']+10*i)
            check(index<symbol_count and primaries[index] and kind in widths and previous<=offset and
                offset+widths[kind]<=len(data),'Invalid/overlapping owner COFF relocation')
            row,_=symbol(index);check(row[4]!=103 and row[2]!='.debug$S','Execution relocation targets a filename/debug symbol')
            addend=data[offset:offset+widths[kind]].hex()
            digest.update(json.dumps((offset,kind,addend,row),separators=(',',':')).encode()+b'\n');previous=offset+widths[kind]
        result[name]=dict(size=section['size'],flags=section['flags'],raw_sha256=hashlib.sha256(data).hexdigest(),
                          relocations=section['nrel'],normalized_relocations_sha256=digest.hexdigest())
    check(set(result)=={'.text$mn','.data'} and result['.text$mn']['size']==0 and result['.text$mn']['relocations']==0 and result['.data']['size']==8336 and result['.data']['relocations']==0 and not imports and exports=={'boom_mhn_virtual_pool','boom_mhn_virtual_rows','boom_mhn_virtual_selectors'},'Exact data-only MHVR fixture without executable/unwind sections required')
    return dict(machine=machine,characteristics=characteristics,sections=result,exports=sorted(exports),imports=sorted(imports),
        nondebug_primary_symbols=defined_symbols,nondebug_symbols_sha256=symbol_hash.hexdigest())


artifact,checked,save=B.artifact,B.checked,B.save
def read(path):return json.loads(Path(path).read_bytes())

def validate_inputs(args):
 cft=load('special_formal_complete_coff',ROOT/'scripts/jimage-owner-candidate.py');refs=[artifact(x)for x in (__file__,B.__file__,B.O.__file__,B.D.__file__,cft.__file__,args.fixture_assembly)]
 cp=artifact(args.production_candidate);vp=artifact(args.production_verification);candidate=read(args.production_candidate);proof=read(args.production_verification)
 check(proof.get('verified')is True and proof.get('candidate')==cp and proof.get('complete_COFF_equal')is True,'Exact typed Special production proof')
 check(len(candidate['units'])==1 and candidate['units'][0]['role']=='mhn-intrinsic-typed-dispatch','Exactly one typed dispatch production unit')
 unit=candidate['units'][0];refs += [cp,vp,checked(candidate['source_model'])]
 check(any(row.get('object')==unit['object']for row in proof['units']),'Production proof exact actual object')
 for key in ('assembly','canonical_assembly','object','canonical_object'):refs.append(checked(unit[key]))
 check(cft.normalized_coff(unit['object']['path'])==cft.normalized_coff(unit['canonical_object']['path']),'Full typed dispatch COFF comparison')
 api=load('special_formal_current_renderer',args.source_api)
 check(api.render().encode()==Path(unit['assembly']['path']).read_bytes(),'Current Special v2 API replays exact production ASM')
 refs += [artifact(args.source_api),artifact(api.SHAPE),artifact(api.KERNEL)]
 fixture_ref=artifact(args.fixture_verification);fixture=read(args.fixture_verification)
 check(fixture.get('verified')is True and fixture.get('complete_PE_byte_equal')is True and fixture.get('complete_fixture_COFF_equal')is True,'Complete fixture COFF/PE proof')
 check(fixture['production_candidate']==cp and fixture['production_verification']==vp and fixture['production_object']==unit['object']and fixture['unit']==unit,'Fixture exact production bindings')
 source=args.fixture_assembly.read_bytes();check(Path(checked(fixture['fixture_assembly'])['path']).read_bytes()==source,'Full local fixture ASM source identity')
 objects=fixture['fixture_objects'];check(len(objects)==2,'Both local fixture objects')
 for item in objects:
  refs.append(checked(item));assembly=Path(item['path']).with_suffix('.asm');check(assembly.read_bytes()==source,'Full actual/canonical local data source replay');refs.append(artifact(assembly))
 actual=normalized_fixture_coff(objects[0]['path']);canonical=normalized_fixture_coff(objects[1]['path'])
 check(actual==canonical and actual['sections']['.data']['raw_sha256']==hashlib.sha256(bytes(8336)).hexdigest(),'Exact data-only zero8336B fixture COFF')
 qp=checked(fixture['source_query_candidate']);qv=checked(fixture['source_query_verification']);qcandidate=read(qp['path']);qproof=read(qv['path']);query=fixture['source_query_unit']
 check(qproof.get('verified')is True and qproof['candidate']==qp and qcandidate['units']==[query],'Actual frozen virtual-source query/interner object')
 check(set(query['exports'])=={'boom_mhn_virtual_owner_intern','boom_mhn_virtual_source_query'},'Source query object, no production directory substituted')
 for key in ('assembly','canonical_assembly','object','canonical_object'):refs.append(checked(query[key]))
 check(cft.normalized_coff(query['object']['path'])==cft.normalized_coff(query['canonical_object']['path']),'Full actual source-query COFF')
 refs += [qp,qv,fixture_ref,checked(fixture['actual_image']),checked(fixture['canonical_image']),checked(fixture['runtime']),fixture['fixture_assembly']]
 check(fixture['actual_image']['digest']==fixture['canonical_image']['digest'],'Full fixture PE digest equality')
 if args.fixture_dll:check(artifact(args.fixture_dll)==fixture['actual_image'],'Execution DLL exact identity')
 if args.runtime_dll:check(artifact(args.runtime_dll)==fixture['runtime'],'Runtime exact identity')
 recorded={str(Path(ref['path']).resolve()).casefold():ref for ref in fixture['inputs']}
 for label,image_name in (('actual','actual_image'),('canonical','canonical_image')):
  command_path=Path(fixture[image_name]['path']).with_name('link-command.json');command=read(command_path);key='object'if label=='actual'else'canonical_object'
  refs.append(artifact(command_path));check(command.count(unit[key]['path'])==1 and command.count(query[key]['path'])==1,'Production and query appear exactly once in actual LINK')
  for value in command:
   if value.lower().endswith(('.obj','.lib','.exe')):
    identity=str(Path(value).resolve()).casefold();check(identity in recorded,'LINK input was recorded');refs.append(checked(recorded[identity]))
 prior=[];cases=[]
 for path in args.prior_native_verification:
  old=read(path);ref=artifact(path)
  check(old.get('verified')is True and old.get('all_owners_heaps_closed')is True and old.get('inputs_before_after_equal')is True,'Prior native cleanup/input proof')
  check(old['production_candidate']==cp and old['production_verification']==vp and old['production_object']==unit['object'],'Prior native exact production object')
  check(old['fixture_verification']==fixture_ref and fixture['actual_image']in old['inputs']and fixture['runtime']in old['inputs'],'Prior native exact image/runtime/fixture')
  check(old['case_count']==len(old['cases'])and old['requests']==sum(c['requests']for c in old['cases'])and all(c['verified']for c in old['cases']),'Prior native case accounting')
  prior.append(ref);refs.append(ref);cases += old['cases']
 check(len({c['case']for c in cases})==len(cases),'Prior native cases may not be counted twice')
 if args.validate_inputs_only:check(prior,'Direct validation requires sealed native receipts')
 refs=list({str(Path(ref['path']).resolve()).casefold():ref for ref in refs}.values())
 return dict(candidate=cp,verification=vp,unit=unit,fixture=fixture,fixture_ref=fixture_ref,inputs=refs,prior=prior,prior_case_count=len(cases),prior_requests=sum(c['requests']for c in cases))

def run_cases(rt,make_fixture,suite):
 runners={'smoke':run_smoke_cases,'extended':run_extended_cases}
 return [case for runner in (runners.values()if suite=='all'else[runners[suite]])for case in runner(rt,make_fixture)]

def main(args):
 out=args.output.resolve();out.mkdir();direct=[];last=[];start=time.monotonic()
 try:
  bound=validate_inputs(args);direct=bound['inputs']
  if args.validate_inputs_only:
   check(all(artifact(ref['path'])==ref for ref in direct),'Direct inputs unchanged after validation')
   print(json.dumps(save(out/'input-validation.json',dict(verified=True,native_tests_executed=False,scope='Direct production/source/complete fixture and sealed native validation',
    production_candidate=bound['candidate'],production_verification=bound['verification'],production_object=bound['unit']['object'],
    prior_case_count=bound['prior_case_count'],prior_service_requests=bound['prior_requests'],sealed_prior_native=bound['prior'],
    inputs=direct,inputs_before_after_equal=True,historical_SourceV_and_parent_graph_not_recursively_replayed=True))),flush=True);return
  fixture=bound['fixture'];save(out/'owned-job.json',dict(pid=os.getpid(),recommended_external_owned_timeout_seconds=90))
  with os.add_dll_directory(str(Path(fixture['runtime']['path']).parent)):
   rt=C.WinDLL(fixture['runtime']['path'])
   def make(name):
    d=out/name;d.mkdir();image=d/'special.dll';shutil.copyfile(fixture['actual_image']['path'],image)
    f=Fixture(rt,C.WinDLL(str(image)));last[:]=[f,name];return f
   cases=run_cases(rt,make,args.suite)
  check(all(artifact(ref['path'])==ref for ref in direct),'Direct inputs unchanged after native cases')
  result=dict(verified=True,production_candidate=bound['candidate'],production_verification=bound['verification'],production_object=bound['unit']['object'],
   fixture_verification=bound['fixture_ref'],case_count=len(cases),requests=sum(c['requests']for c in cases),cases=cases,all_owners_heaps_closed=True,
   inputs=direct,inputs_before_after_equal=True,controlled_raw_Java_entry_ABI_not_full_Java=True,whole_VM_or_game_startup_acceptance=False,elapsed_seconds=time.monotonic()-start)
  print(json.dumps(save(out/'verification.json',result)),flush=True)
 except BaseException as error:
  observation={}
  if last:
   f,name=last;observation=dict(case=name,Context=bytes(f.ctx).hex(),owner=bytes(f.intrinsic_owner).hex(),old_owner=bytes(f.owner).hex(),typed_state=bytes(f.typed_state).hex())
  save(out/'first-failure.json',dict(error=repr(error),traceback=traceback.format_exc(),observation=observation,inputs=direct));raise

if __name__=='__main__':
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--production-candidate',type=Path,required=True)
 parser.add_argument('--production-verification',type=Path,required=True)
 parser.add_argument('--source-api',type=Path,default=ROOT/'scripts/method-handle-special-dispatch-source.py')
 parser.add_argument('--fixture-verification',type=Path,required=True)
 parser.add_argument('--fixture-assembly',type=Path,default=FIXTURE_ASSEMBLY)
 parser.add_argument('--fixture-dll',type=Path)
 parser.add_argument('--runtime-dll',type=Path)
 parser.add_argument('--prior-native-verification',type=Path,action='append',default=[])
 parser.add_argument('--suite',choices=('all','smoke','extended'),default='all')
 parser.add_argument('--validate-inputs-only',action='store_true')
 parser.add_argument('--output',type=Path,required=True)
 main(parser.parse_args())
