"""Root-invoked finite VRG1 native runner; never builds a game or records draws.

Default controlled metadata has no GPU objects. Optional real-frame scope uses
the unchanged public lower's own hidden HWND/acquire/abort lifecycle. Only Root
may execute machine/native stages for this component's initial publication.
"""
import argparse
import ctypes as C
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import threading

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    result=importlib.util.module_from_spec(spec);spec.loader.exec_module(result);return result
S=module('vrg_native_source',ROOT/'scripts/vulkan-record-guard-source.py')
F=module('vrg_existing_frame_data',ROOT/'tests/vulkan_frame_owner_native.py')
P,U,Q=C.c_void_p,C.c_uint32,C.c_uint64
ASM=ROOT/'tests/fixtures/vulkan_record_guard.asm'
HELPERS={'fixture_vrg_seed','fixture_vrg_mock_fault','fixture_vrg_probe','fixture_vrg_unexpected_gpu_calls'}

def check(value,message):
    if not value:raise AssertionError(message)
def checked(ref):
    current=S.artifact(ref['path'])
    check(all(current['digest'][k]==ref['digest'][k]for k in('size','sha256')),'changed direct input '+ref['path'])
    return Path(ref['path'])
def save(path,value):
    with Path(path).open('x',encoding='utf-8',newline='\n')as f:f.write(json.dumps(value,indent=2)+'\n')
    return S.artifact(path)
def addr(value):
    return value if isinstance(value,int)else(C.cast(value,P).value if value is not None else 0)


def inputs(candidate,verification):
    c=json.loads(Path(candidate).read_text());v=json.loads(Path(verification).read_text())
    check(v['verified']and v['complete_COFF_equal']and v['complete_PE_byte_equal']and
          v['inputs_before_after_equal']and v['candidate']==S.artifact(candidate),'exact production pair/PE proof')
    check(c['record_guard_abi']==S.ABI and c['old_combined_object_linked']is False,'VRG1 ABI and unique combined replacement')
    source=json.loads(checked(c['source_handoff']).read_text());model=json.loads(checked(source['source_model']).read_text())
    check(source['verified']and source['source_only']and model['record_guard_abi']==S.ABI,'source-only producer authority')
    check(model['guard_fragment_SHA256']==S.KERNEL_SHA256 and model['complete_old_repaired_source_inverse'],'current guard kernel/inverse')
    for r in source['inputs']:checked(r)
    units=c['units'];check(len(units)==2,'one combined guard lower and one unchanged Win32 unit')
    window=next(u for u in units if u['role']=='win32-hidden-window-owner')
    lower=next(u for u in units if u is not window)
    check(lower['assembly']['digest']==source['assembly']['digest']and
          lower['canonical_assembly']['digest']==source['canonical_assembly']['digest'],'whole produced source equality')
    direct=[S.artifact(p)for p in(__file__,ASM,S.__file__,F.__file__,F.S.__file__,F.B.__file__,F.W.__file__,candidate,verification)]
    for u in units:direct += [u[k]for k in('assembly','object','canonical_assembly','canonical_object')]
    direct += [c['source_handoff'],source['source_model'],*source['inputs']]
    for r in direct:checked(r)
    return c,direct


def build_fixture(output,c):
    output.mkdir();V=F.B;reader=module('vrg_fixture_COFF',ROOT/'scripts/jimage-owner-candidate.py')
    units=[];images=[]
    exports=F.S.EXPORTS|F.S.LEGACY_EXPORTS|S.EXPORTS|HELPERS
    for mode in('actual','canonical'):
        d=output/mode;d.mkdir();a=d/'fixture.asm';o=d/'fixture.obj';image=d/'record-guard-native.dll'
        a.write_bytes(ASM.read_bytes())
        V.execute([V.TOOLS/'ml64.exe','/nologo','/c','/Fo'+str(o),a],d/'assembler.log')
        key='object'if mode=='actual'else'canonical_object'
        command=[V.TOOLS/'link.exe','/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/INCREMENTAL:NO',
                 '/DYNAMICBASE','/NXCOMPAT','/BREPRO','/OUT:'+str(image),*[u[key]['path']for u in c['units']],o,
                 *[V.SDK/(n+'.lib')for n in('kernel32','user32')],*['/EXPORT:'+n for n in sorted(exports)]]
        save(d/'link-command.json',[str(x)for x in command]);V.execute(command,d/'linker.log')
        units.append(dict(assembly=S.artifact(a),object=S.artifact(o),facts=reader.normalized_coff(o)))
        images.append(S.artifact(image))
    check(units[0]['facts']==units[1]['facts']and Path(images[0]['path']).read_bytes()==Path(images[1]['path']).read_bytes(),
          'complete fixture COFF/PE equality')
    return save(output/'verification.json',dict(verified=True,complete_COFF_equal=True,complete_PE_equal=True,
        production_units=c['units'],helper_source=S.artifact(ASM),actual_image=images[0],canonical_image=images[1],
        actual_unit={k:v for k,v in units[0].items()if k!='facts'},canonical_unit={k:v for k,v in units[1].items()if k!='facts'},
        production_instructions_patched=False,controlled_metadata_not_real_GPU_handles=True))


class Api:
    def __init__(self,image):
        self.dll=C.WinDLL(str(image));self.requests=0;self.lock=threading.Lock()
        self.entries={}
        for prefix,defs in((F.S.BASE_PREFIX,dict(init=1,open=2,clear_read=3,present=2,pump=2,close=1)),
                          (F.S.CONTROL_PREFIX,dict(init=2,attach=1,child_acquire=3,child_release=2,begin=4,end=2,abort=2,close=1,status=3,pump=2))):
            for name,n in defs.items():self.entries[prefix+name]=C.cast(getattr(self.dll,prefix+name),P).value
        for n in S.EXPORTS:self.entries[n]=C.cast(getattr(self.dll,n),P).value
        self.probe=F.function(self.dll,'fixture_vrg_probe',U,P,P,P)
        self.seed=F.function(self.dll,'fixture_vrg_seed',U,P,P,P,Q)
        self.fault=F.function(self.dll,'fixture_vrg_mock_fault',Q,P,U,Q)
    def invoke(self,name,*args):
        argv=(Q*4)(*[addr(a)for a in args],*[0]*(4-len(args)));result=(Q*2)()
        with self.lock:self.requests+=1
        value=self.probe(self.entries[name],argv,result)
        check(U.from_address(C.addressof(result)+4).value==0,'all8 nonvolatile GPRs preserved')
        check(value==U.from_address(C.addressof(result)).value,'native status returned consistently')
        return value
    def call(self,name,*args):return self.invoke(F.S.CONTROL_PREFIX+name,*args)
    def base_call(self,name,*args):return self.invoke(F.S.BASE_PREFIX+name,*args)
    def acquire(self,owner,frame,out,size=192):return self.invoke('boom_vulkan_frame_record_acquire',owner,frame,out,size)
    def release(self,owner,packet):return self.invoke('boom_vulkan_frame_record_release',owner,packet)
    def no_gpu(self):check(U.in_dll(self.dll,'fixture_vrg_unexpected_gpu_calls').value==0,'no mock call reached any GPU dispatch')


class Mock:
    def __init__(self,api,sequence=1):
        self.api=api;self.base=(Q*512)();self.owner=(Q*256)();self.frame=F.Guarded(128)
        self.b=C.addressof(self.base);self.o=C.addressof(self.owner)
        check(api.seed(self.b,self.o,self.frame.address,sequence)==0,'controlled ASM metadata construction')
    def guard(self):
        out=F.Guarded(192);check(self.api.acquire(self.o,self.frame.address,out.address)==0,'canonical guard acquisition');out.guards()
        check(out.bytes()[64:]==self.frame.bytes(),'canonical full128 output')
        check(struct.unpack_from('<4I',out.bytes())==(0x31475256,1,192,1),'VRG1 packet header')
        return out
    def release(self,g):check(self.api.release(self.o,g.address)==0,'exact packet releases owned guard')


def controlled(api,add):
    m=Mock(api);g=m.guard();before=g.bytes();m.release(g);check(g.bytes()==before,'release input is readonly');add('canonical-packet-and-CABI')
    m=Mock(api)
    for offset in range(0,128,4):
        changed=F.Guarded(128);C.memmove(changed.address,m.frame.address,128)
        C.c_ubyte.from_address(changed.address+offset).value^=1
        out=F.Guarded(192);old=out.bytes()
        check(api.acquire(m.o,changed.address,out.address)==13 and out.bytes()==old,'all Frame fields/cmd/image/reserved mismatch reject without publication')
        out.guards();changed.guards()
    g=m.guard();check(F.qword(g.address,24)==0xA700000000010001,'failed packets consumed no sequence');m.release(g);add('full-Frame-mismatch-no-consumption')
    m=Mock(api);out=F.Guarded(192)
    for frame,target,size in((0,out.address,192),(m.frame.address+1,out.address,192),(m.o,out.address,192),
        (m.b,out.address,192),(m.frame.address,0,192),(m.frame.address,1,192),(m.frame.address,out.address,191),
        (m.frame.address,m.frame.address,192),(m.frame.address,m.frame.address+8,192),
        (m.frame.address,m.o+128,192),(m.frame.address,m.b+4000,192),
        (0xFFFFFFFFFFFFFF80,out.address,192),(m.frame.address,0xFFFFFFFFFFFFFF80,192)):
        before=out.bytes();check(api.acquire(m.o,frame,target,size)==87,'null/size/alignment/overlap rejected');check(out.bytes()==before,'failed output unchanged')
    g=m.guard();m.release(g);out.guards();add('input-output-domain-and-partial-overlap')
    m=Mock(api);g=m.guard();out=F.Guarded(768);frame=F.Guarded(128)
    for name,args in [('end',(m.o,F.qword(m.frame.address,24))),('abort',(m.o,F.qword(m.frame.address,32))),
        ('child_release',(m.o,F.qword(m.frame.address,32))),('child_acquire',(m.o,out.address,768)),
        ('begin',(m.o,F.qword(m.frame.address,32),frame.address,128)),('close',(m.o,)),('attach',(m.o,)),('pump',(m.o,1))]:
        check(api.call(name,*args)==170,'guard blocks inherited mutator '+name)
    for name,args in [('open',(m.b,1)),('close',(m.b,)),('present',(m.b,0)),('clear_read',(m.b,0,1)),('pump',(m.b,1))]:
        check(api.base_call(name,*args)==170,'attached base reservation '+name)
    check(api.acquire(m.o,1,1)==170,'recursive acquire rejects before bad packet access')
    check(api.call('init',m.o,m.b)==5023 and api.base_call('init',m.b)==5023,'live objects cannot be reinitialized')
    status=F.Guarded(128);check(api.call('status',m.o,status.address,128)==0 and F.dword(status.address,44)==3,'read-only status preserves recording phase')
    m.release(g);api.no_gpu();add('all-lifecycle-busy-and-readable-status')
    m=Mock(api);g=m.guard()
    check(api.release(m.o,0)==87 and api.release(m.o,m.o)==87,'zero and owner-overlap release not success')
    for off in range(0,192,4):
        bad=F.Guarded(192);C.memmove(bad.address,g.address,192);C.c_ubyte.from_address(bad.address+off).value^=1
        before=bad.bytes();check(api.release(m.o,bad.address)==13 and bad.bytes()==before,'immutable header/realm/token/fullFrame reject')
        check(api.acquire(m.o,1,1)==170,'bad release preserved actual live lease')
    m.release(g);check(api.release(m.o,g.address)==5023,'empty/repeated release is not success');add('readonly-release-packet-all-fields')
    a=Mock(api);b=Mock(api);ga=a.guard();gb=b.guard()
    check(F.qword(ga.address,24)==F.qword(gb.address,24),'counter collision intentionally reproduced')
    check(api.release(b.o,ga.address)==13 and api.release(a.o,gb.address)==13,'equal-token cross-owner packet rejected')
    a.release(ga);b.release(gb);add('two-live-owners-cross-packet')
    m=Mock(api);old=m.guard();m.release(old);current=m.guard()
    check(F.qword(old.address,24)!=F.qword(current.address,24),'guard sequence advances without reuse')
    check(api.release(m.o,old.address)==13,'old same-owner sequence packet rejected');m.release(current);add('old-sequence-packet')
    m=Mock(api);g=m.guard()
    for selector,new in((1,2),(2,2),(3,0xF600000000020001),(4,0xD600000000020001),(5,F.dword(g.address,48)^1),(9,0x5679),(10,0x9ABD),(11,1)):
        previous=api.fault(m.o,selector,new)
        check(api.release(m.o,g.address)==13,'mock epoch/canonical inconsistency retains guard')
        api.fault(m.o,selector,previous)
        check(api.acquire(m.o,1,1)==170,'guard remains real after mismatch')
    for selector in(6,7):
        previous=api.fault(m.o,selector,1)
        check(api.release(m.o,g.address)==170,'release respects dispatch or another active call')
        check(api.fault(m.o,selector,previous)==1,'release did not unlock an unowned entry')
    m.release(g);add('controlled-domain-corruption-and-CAS-ownership')
    m=Mock(api,0xFFFFFFFE);g=m.guard();check(F.qword(g.address,24)==0xA700FFFFFFFE0001,'last admitted sequence');m.release(g)
    out=F.Guarded(192);before=out.bytes();check(api.acquire(m.o,m.frame.address,out.address)==13 and out.bytes()==before,'counter exhaustion no wrap/publication')
    m=Mock(api,0);check(api.acquire(m.o,m.frame.address,out.address)==13,'zero next sequence rejected');add('monotonic-overflow-and-zero-counter')
    m=Mock(api);previous=api.fault(m.o,8,0);out=F.Guarded(192)
    check(api.acquire(m.o,m.frame.address,out.address)==13 and api.release(m.o,out.address)==13,'old unextended stamp rejected')
    api.fault(m.o,8,previous);g=m.guard();m.release(g);add('explicit-VRG1-stamp')
    m=Mock(api);g=m.guard();results=[]
    t=threading.Thread(target=lambda:results.extend([api.release(m.o,g.address),api.acquire(m.o,1,1)]));t.start();t.join(10)
    check(not t.is_alive()and results==[1444,1444],'foreign thread denied without lease theft');m.release(g);add('foreign-thread-lease-preservation')
    errors=[];barrier=threading.Barrier(4)
    def parallel():
        try:
            local=Mock(api);barrier.wait(10)
            for _ in range(8):gg=local.guard();local.release(gg)
        except BaseException as e:errors.append(type(e).__name__+': '+str(e))
    threads=[threading.Thread(target=parallel)for _ in range(4)]
    for t in threads:t.start()
    for t in threads:t.join(20)
    check(not any(t.is_alive()for t in threads)and not errors,'four OS-thread independent controlled owners: '+repr(errors));api.no_gpu();add('four-OS-thread-independent-owners')


def real_frame(api,add):
    base=F.Base(api).open();owner=F.Sidecar(api,base);child=owner.acquire();token=F.qword(child.address,24)
    packet=None;live=False
    try:
        frame=owner.begin(token);packet=F.Guarded(192)
        check(api.acquire(owner.address,frame.address,packet.address)==0,'actual public acquired Frame admission');live=True
        check(packet.bytes()[64:]==frame.bytes(),'real canonical Frame128 exact')
        check(api.call('end',owner.address,F.qword(frame.address,24))==170 and api.call('abort',owner.address,token)==170,'actual frame cannot be consumed while guarded')
        check(api.release(owner.address,packet.address)==0,'actual frame guard released');live=False
        owner.abort(token);owner.release(token);owner.close();base.close();add('real-hidden-HWND-acquire-guard-release-abort-close')
    finally:
        if live:api.release(owner.address,packet.address)
    # A failure above remains a failure; do not clear private fields to fake close.
    old=packet
    base.open();check(api.call('attach',owner.address)==0,'reattach same initialized Sidecar without zeroing')
    child=owner.acquire();token=F.qword(child.address,24);frame=owner.begin(token);packet=F.Guarded(192)
    check(api.acquire(owner.address,frame.address,packet.address)==0,'new session canonical guard')
    check(F.qword(old.address,24)!=F.qword(packet.address,24),'monotonic guard sequence survived actual close/open')
    check(api.release(owner.address,old.address)==13,'old session packet cannot consume new lease')
    check(api.release(owner.address,packet.address)==0,'new session packet releases exact lease')
    owner.abort(token);owner.release(token);owner.close();base.close();add('real-reopen-same-Sidecar-stale-packet')


def worker(cpath,vpath,fixture,scope,output):
    c,direct=inputs(cpath,vpath);f=json.loads(Path(fixture).read_text())
    check(f['verified']and f['complete_COFF_equal']and f['complete_PE_equal']and f['production_units']==c['units']and f['helper_source']==S.artifact(ASM),'exact fixture and production identity')
    for r in(f['actual_image'],f['canonical_image'],f['helper_source'],
             f['actual_unit']['assembly'],f['actual_unit']['object'],f['canonical_unit']['assembly'],f['canonical_unit']['object']):checked(r)
    api=Api(f['actual_image']['path']);cases=[]
    if scope in('control','all'):controlled(api,cases.append)
    if scope in('real-frame','all'):real_frame(api,cases.append)
    api.no_gpu()
    for r in direct:checked(r)
    return save(Path(output)/'verification.json',dict(verified=True,production_candidate=S.artifact(cpath),production_verification=S.artifact(vpath),
        production_units=c['units'],fixture_verification=S.artifact(fixture),cases=cases,case_count=len(cases),production_requests=api.requests,
        scope=scope,controlled_metadata_not_actual_GPU_resources=scope in('control','all'),
        real_hidden_frame_lifecycle_tested=scope in('real-frame','all'),mock_GPU_dispatch_calls=0,
        original_shaders_drawn=False,Java_or_game_executed=False,new_guard_submits_GPU_work=False,
        inputs=direct,inputs_before_after_equal=True))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--candidate',type=Path);p.add_argument('--verification',type=Path)
    p.add_argument('--source-verification',type=Path);p.add_argument('--prepare-only',action='store_true')
    p.add_argument('--validate-inputs-only',action='store_true');p.add_argument('--reuse-fixture',type=Path)
    p.add_argument('--scope',choices=('control','real-frame','all'),default='control')
    p.add_argument('--output',type=Path);p.add_argument('--worker',action='store_true')
    a=p.parse_args()
    if a.prepare_only:
        check(a.source_verification and a.output,'explicit source authority/output required')
        source=json.loads(a.source_verification.read_text());model=json.loads(checked(source['source_model']).read_text())
        check(source['verified']and source['source_only']and model['record_guard_abi']==S.ABI,'current source-only plan input')
        output=a.output.resolve();check(output.is_relative_to(ROOT/'.boom')and not output.exists(),'fresh ignored output');output.mkdir(parents=True)
        print(json.dumps(save(output/'native-plan.json',dict(source=S.artifact(a.source_verification),helper=S.artifact(ASM),native_runner=S.artifact(__file__),
            required_candidate_fields=['record_guard_abi','old_combined_object_linked:false','source_handoff:sourceVerificationArtifact','units:combined+Win32'],
            required_machine_verification=['verified','candidate','complete_COFF_equal','complete_PE_byte_equal','inputs_before_after_equal'],
            scopes=['controlled metadata/counter/domain/CABI/4OS; no GPU handles executed','optional real hidden acquired Frame and public abort/close; no draw'],
            machine_or_native_executed=False))))
        return
    check(a.candidate and a.verification,'explicit production candidate/verification required')
    c,direct=inputs(a.candidate,a.verification)
    if a.validate_inputs_only:
        print(json.dumps(dict(verified=True,inputs=len(direct),native_executed=False)));return
    check(a.output,'fresh output required');output=a.output.resolve()
    check(output.is_relative_to(ROOT/'.boom')and(a.worker or not output.exists()),'fresh ignored output required')
    if a.worker:
        check(a.reuse_fixture,'worker fixture required');print(json.dumps(worker(a.candidate,a.verification,a.reuse_fixture,a.scope,output)));return
    output.mkdir(parents=True)
    fixture=S.artifact(a.reuse_fixture)if a.reuse_fixture else build_fixture(output/'fixture',c)
    args=[sys.executable,str(Path(__file__).resolve()),'--worker','--candidate',str(a.candidate.resolve()),'--verification',str(a.verification.resolve()),
          '--reuse-fixture',fixture['path'],'--scope',a.scope,'--output',str(output)]
    result=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=90,creationflags=0x08000000)
    (output/'worker-stdout.txt').write_bytes(result.stdout);(output/'worker-stderr.txt').write_bytes(result.stderr)
    check(result.returncode==0,'owned native child failed; preserve output')
    print(json.dumps(S.artifact(output/'verification.json')))


if __name__=='__main__':
    main()
