"""Explicit Root-only real buffer-copy/readback and resource-lifetime fixture."""
from pathlib import Path
import argparse
import ctypes as C
import importlib.util
import json
import struct
import sys
import threading
import traceback
from uuid import uuid4

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('ubo687_native_Source',HERE.parent/'scripts/vulkan-ui-uniform-upload-source.py');S=importlib.util.module_from_spec(spec);spec.loader.exec_module(S)
P,U,Q=C.c_void_p,C.c_uint32,C.c_uint64


def need(ok,why):
    if not ok:raise AssertionError(why)


class Block:
    def __init__(self,n,zero=True):
        self.n=n;self.store=C.create_string_buffer(n+64);self.p=(C.addressof(self.store)+31)&~15
        C.memset(C.addressof(self.store),0xa5,n+64)
        if zero:C.memset(self.p,0,n)
    def bytes(self):return C.string_at(self.p,self.n)
    def put(self,b):need(len(b)<=self.n,'bounded fixture input');C.memmove(self.p,bytes(b),len(b))
    def guards(self):
        start=C.addressof(self.store);end=start+C.sizeof(self.store)
        need(C.string_at(start,self.p-start)==b'\xa5'*(self.p-start)and
             C.string_at(self.p+self.n,end-self.p-self.n)==b'\xa5'*(end-self.p-self.n),'native output guards')


class WindowConfig(C.Structure):
    _fields_=[('magic',U),('abi',U),('size',U),('reserved',U),('name',P),('name_units',U),('width',U),
              ('title',P),('title_units',U),('height',U),('reserved48',Q),('reserved56',Q)]


class Api:
    def __init__(self,path):
        self.dll=C.WinDLL(str(path));self.fn={}
        definitions={
            **{'boom_vulkan_frame_base_'+n:[P]*a for n,a in dict(init=1,open=2,close=1).items()},
            'boom_vulkan_frame_owner_init':[P,P],'boom_vulkan_frame_owner_attach':[P],
            'boom_vulkan_frame_owner_close':[P],'boom_vulkan_frame_owner_status':[P,P,U],
            'boom_vulkan_frame_owner_child_acquire':[P,P,U],'boom_vulkan_frame_owner_child_release':[P,Q],
            'boom_vulkan_frame_owner_begin':[P,Q,P,U],'boom_vulkan_frame_owner_end':[P,Q],
            'boom_vulkan_frame_owner_abort':[P,Q],
            'boom_vulkan_frame_record_acquire':[P,P,P,U],'boom_vulkan_frame_record_release':[P,P],
            S.PREFIX+'init_v1':[P,P,P],S.PREFIX+'open_v1':[P,P,Q],S.PREFIX+'view_acquire_v1':[P,P,U],
            S.PREFIX+'view_release_v1':[P,P],S.PREFIX+'close_v1':[P],S.PREFIX+'status_v1':[P,P,U],
            'boom_ui_uniform_snapshot_write_v1':[P,Q,P,Q],
            'fixture_ubo_copy_open':[P,P],'fixture_ubo_copy_record':[P,P,P],
            'fixture_ubo_copy_read':[P,P],'fixture_ubo_copy_close':[P]}
        for name,types in definitions.items():
            fn=getattr(self.dll,name);fn.argtypes=types;fn.restype=U;self.fn[name]=fn
    def call(self,name,*args):return int(self.fn[name](*args))
    def own(self,name,*args):return self.call(S.PREFIX+name+'_v1',*args)
    def low(self,name,*args):return self.call('boom_vulkan_frame_owner_'+name,*args)
    def base(self,name,*args):return self.call('boom_vulkan_frame_base_'+name,*args)
    def guard(self,name,*args):return self.call('boom_vulkan_frame_record_'+name,*args)


class Session:
    def __init__(self,api):
        self.api=api;self.base=Block(4096);self.side=Block(2048)
        self.name=C.create_unicode_buffer('Boom_UBO687_'+uuid4().hex)
        self.title=C.create_unicode_buffer('Own hidden immutable UBO copy fixture')
        self.window=WindowConfig(0x46435757,1,64,0,C.addressof(self.name),len(self.name.value),64,
            C.addressof(self.title),len(self.title.value),48,0,0)
        self.config=Block(64);self.config.put(struct.pack('<4IQ10I',0x46434b56,1,64,0,C.addressof(self.window),
            0x402000,2,2,1,6,0,0,0,0,0))
        need(api.base('init',self.base.p)==0 and api.base('open',self.base.p,self.config.p)==0,'actual hardware ABI2 lower hidden open')
        need(api.low('init',self.side.p,self.base.p)==0 and api.low('attach',self.side.p)==0,'real public653 attach')
        self.closed=False
    def close(self):
        need(self.api.low('close',self.side.p)==0,'all real children released before detach')
        need(self.api.base('close',self.base.p)==0,'actual Vulkan/window close')
        self.closed=True
    def status(self):
        out=Block(128,False);need(self.api.low('status',self.side.p,out.p,128)==0,'public lower status');out.guards();return out.bytes()


def snapshot(api,seed=1,program=1):
    # Named column-major matrix lanes,non-symmetric and finite;no JSON defaults.
    values=[float(seed+i)/32 for i in range(32)]+[0.25,0.5,0.75,0.625]
    raw=struct.pack('<4I36f',0x31554942,1,program,7,*values)
    src,dst=Block(160),Block(176);src.put(raw)
    need(api.call('boom_ui_uniform_snapshot_write_v1',src.p,160,dst.p,176)==0,'actual667 ASM Ready writer')
    need(dst.bytes()[32:]==struct.pack('<36f',*values),'actual667 full explicit payload')
    return dst,struct.pack('<36f',*values)


def owner_status(api,o):
    out=Block(128,False);need(api.own('status',o.p,out.p,128)==0,'public new owner status');out.guards();return out.bytes()


def real_copy(api,session,owner,view):
    snap=Block(768);frame=Block(128);guard=Block(192);resources=Block(2048);pixels=Block(144,False)
    child=0;frame_live=False;begin_attempted=False;guard_live=False;resources_attempted=False;complete=False
    try:
        need(api.low('child_acquire',session.side.p,snap.p,768)==0,'fixture genuine public child/Snapshot')
        child=struct.unpack_from('<Q',snap.bytes(),24)[0]
        resources_attempted=True
        need(api.call('fixture_ubo_copy_open',resources.p,snap.p)==0,'real coherent readback buffer allocation')
        begin_attempted=True
        need(api.low('begin',session.side.p,child,frame.p,128)==0,'actual canonical recording frame')
        frame_live=True
        need(api.guard('acquire',session.side.p,frame.p,guard.p,192)==0,'real complete canonical Guard192')
        guard_live=True
        before=owner_status(api,owner)
        need(api.own('close',owner.p)==170,'borrowed immutable resource blocks close')
        need(api.own('view_release',owner.p,view.p)==170,'in-flight/guarded lease must remain pinned')
        after=owner_status(api,owner)
        need(before[40:96]==after[40:96],'busy close/release retains complete handles+identity')
        need(api.call('fixture_ubo_copy_record',resources.p,guard.p+64,view.p)==0,'actual ASM copy commands and memory dependencies')
        need(api.guard('release',session.side.p,guard.p)==0,'exact guard packet release')
        guard_live=False
        token=struct.unpack_from('<Q',frame.bytes(),24)[0]
        result=api.low('end',session.side.p,token)
        for _ in range(2):
            if result!=1460:break
            result=api.low('end',session.side.p,token)
        need(result==0,'exact lower synchronous queue/present-resource completion')
        frame_live=False;complete=True
        need(api.call('fixture_ubo_copy_read',resources.p,pixels.p)==0,'map actual completed GPU buffer copy')
        pixels.guards();return pixels.bytes()
    finally:
        if guard_live:
            need(api.guard('release',session.side.p,guard.p)==0,'failure retain/release real guard');guard_live=False
        if frame_live or (begin_attempted and not complete):
            need(api.low('abort',session.side.p,child)==0,'failed fixture settles exact lower frame before destruction');frame_live=False
        if resources_attempted:need(api.call('fixture_ubo_copy_close',resources.p)==0,'destroy fixture readback only after settled lower')
        if child:need(api.low('child_release',session.side.p,child)==0,'fixture child release last')


def production_cases(api,add):
    s=Session(api);o=Block(2048);active=None
    try:
        need(api.own('init',o.p,s.side.p,s.base.p)==0,'new native owner init')
        need(api.own('init',o.p,s.side.p,s.base.p)==5023,'no reinitialization of live owner')
        wrong,_=snapshot(api,program=2);need(api.own('open',o.p,wrong.p,176)==13,'program2 cannot become program1')
        ready,expected=snapshot(api,seed=1);original=ready.bytes()
        for ptr,size in((0,176),(ready.p+1,176),(ready.p,175),(o.p,176),(s.side.p,176),(s.base.p,176)):
            need(api.own('open',o.p,ptr,size)!=0,'bad/overlapping source rejected before resources')
        need(api.own('open',o.p,ready.p,176)==0,'real immutable UBO create/bind/map/copy')
        need(ready.bytes()==original,'production never modifies Ready snapshot')
        need(api.own('open',o.p,ready.p,176)==5023,'ready resource rejects updates')
        view=Block(128,False);need(api.own('view_acquire',o.p,view.p,128)==0,'single native immutable view')
        active=view
        out=Block(128,False);old=out.bytes()
        need(api.own('view_acquire',o.p,out.p,128)==170 and out.bytes()==old,'second view refuses unchanged output')
        need(struct.unpack_from('<4I',view.bytes())==(0x31565555,1,128,1),'actual View128 identity header')
        need(struct.unpack_from('<QQ',view.bytes(),80)==(0,144),'actual offset0/range144')
        for at in range(0,128,8):
            fake=Block(128);changed=bytearray(view.bytes());changed[at]^=1;fake.put(changed)
            need(api.own('view_release',o.p,fake.p)==13,'every full packet field bound')
        cross=[]
        t=threading.Thread(target=lambda:cross.append(api.own('close',o.p)));t.start();t.join(5)
        need(not t.is_alive()and cross==[1444],'wrong OS thread cannot consume owner or view')
        got=real_copy(api,s,o,view)
        need(got==expected and ready.bytes()==original,'144 actual GPU-copy bytes equal original immutable667 payload')
        need(api.own('view_release',o.p,view.p)==0,'complete view released after real lower settled')
        active=None
        need(api.own('view_release',o.p,view.p)==13,'repeated expired view refuses')
        need(api.own('close',o.p)==0,'real buffer/memory/child close')
        status=owner_status(api,o);need(struct.unpack_from('<Q',status,64)[0]==0,'actual public buffer handle cleared')
        newer,new_expected=snapshot(api,seed=3)
        need(api.own('open',o.p,newer.p,176)==0,'new resource generation explicit reopen')
        view2=Block(128,False);need(api.own('view_acquire',o.p,view2.p,128)==0,'new generation view')
        active=view2
        need(view2.bytes()[24:32]!=view.bytes()[24:32]and view2.bytes()[96:104]!=view.bytes()[96:104],
             'view/resource generations never reset on reopen')
        need(api.own('view_release',o.p,view.p)==13,'old generation cannot release current lease')
        need(real_copy(api,s,o,view2)==new_expected,'reopened actual GPU-copy bytes')
        need(api.own('view_release',o.p,view2.p)==0,'second generation exact view release');active=None
        need(api.own('close',o.p)==0,'second generation complete close')
        add(dict(name='real-GPU-copy-two-immutable-generations',copies=2,bytes_each=144,
                 wrong_thread=True,expired_modified_foreign_packet_refusal=True,guarded_busy_close_and_release=True))
    finally:
        if active is not None:need(api.own('view_release',o.p,active.p)==0,'retain/return UBO view after test failure')
        need(api.own('close',o.p)==0,'production owner final retry close')
        s.close()


def fault_cases(api,add):
    mode=U.in_dll(api.dll,'fixture_ubo_fault_mode');calls=U.in_dll(api.dll,'fixture_ubo_fault_calls')
    invalid=U.in_dll(api.dll,'fixture_ubo_invalid_releases');releases=U.in_dll(api.dll,'fixture_ubo_release_calls')
    s=Session(api)
    try:
        for which in(1,2,3):
            o=Block(2048);ready,_=snapshot(api,seed=5)
            mode.value=which;calls.value=invalid.value=releases.value=0
            need(api.own('init',o.p,s.side.p,s.base.p)==0,'fault source variant real owner init')
            try:
                need(api.own('open',o.p,ready.p,176)==31,'allowed ordinary Vulkan error from sole instrumented output')
                need(calls.value==1,'one explicit injected failing operation')
                need(api.own('close',o.p)==0,'actual earlier resources/child cleaned after controlled failure')
                need(invalid.value==0,'poison failure output never destroyed/freed/unmapped')
                need(releases.value==which-1,'only genuinely successful prior resources released')
                add(dict(name='Source-instrumented-output-error-'+str(which),injected_calls=1,
                    real_prior_resource_releases=int(releases.value),invalid_releases=0,counts_as_real_GPU_copy=False))
            finally:
                mode.value=0;need(api.own('close',o.p)==0,'fault owner explicit final close')
    finally:s.close()


def main(args):
    need(args.execute_root_native,'Native is Root-only and requires explicit --execute-root-native')
    out=S.fresh(args.output);mref=S.artifact(args.machine_verification);m=S.read(mref)
    need(m['verified']and m['complete_production_COFF_pair_equal']and m['inputs_before_after_equal']and m['abi']==S.ABI,'Root actual production pair/machine proof')
    refs=[mref,S.artifact(__file__),S.artifact(S.__file__),m['source_verification'],m['DLL'],m['fault_DLL'],
          m['helper_Source_inverse'],m['fault_Source_inverse']]
    for row in refs:S.checked(row)
    cases=[]
    try:
        production_cases(Api(S.checked(m['DLL'])),cases.append)
        fault_cases(Api(S.checked(m['fault_DLL'])),cases.append)
        for row in refs:S.checked(row)
        receipt=S.save(out/'verification.json',dict(verified=True,scope='actual immutable UBO resource+two real GPU144B copies and three separately Source-instrumented output refusals',
            machine_verification=mref,cases=cases,real_GPU_copies=2,actual_immutable_UBO_bytes=144,
            no_shader_uniform_fetch_or_GUI_claim=True,source_instrumented_errors_are_not_GPU_proof=True,
            inputs=refs,inputs_before_after_equal=True,original_Java_draw=False,full_game_ready=False))
        print(json.dumps(receipt),flush=True)
    except BaseException as error:
        S.save(out/'first-failure.json',dict(verified=False,error=repr(error),traceback=traceback.format_exc(),completed_cases=cases));raise


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--execute-root-native',action='store_true');p.add_argument('--machine-verification',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);main(p.parse_args())
