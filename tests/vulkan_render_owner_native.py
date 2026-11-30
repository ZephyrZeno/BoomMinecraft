"""Real hidden HWND + Vulkan GPU tests; no desktop input or client acceptance."""
import argparse
import ctypes as C
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import threading
import time
import traceback
from uuid import uuid4

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
P,U,Q=C.c_void_p,C.c_uint32,C.c_uint64
def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
S=module('vulkan_render_formal_source',ROOT/'scripts/vulkan-render-owner-source.py')
W=module('vulkan_unchanged_Win32_fixture_types',ROOT/'tests/win32_window_owner_native.py')
def check(value,message):
    if not value:raise AssertionError(message)
def function(dll,name,result,*args):
    fn=getattr(dll,name);fn.restype=result;fn.argtypes=args;return fn

class Api:
    def __init__(self,path):
        self.dll=C.WinDLL(str(path));self.requests=0
        self.fn={name:function(self.dll,'boom_vulkan_render_owner_'+name,U,*args)for name,args in
            dict(init=[P],open=[P,P],clear_read=[P,U,P],present=[P,U],pump=[P,U],close=[P]).items()}
    def call(self,name,*args):self.requests+=1;return self.fn[name](*args)

class Owner:
    def __init__(self,api):
        self.api=api;self.storage=(Q*512)();self.address=C.addressof(self.storage)
        self.name=C.create_unicode_buffer('Boom_ASM_Vulkan_'+uuid4().hex)
        self.title=C.create_unicode_buffer('Native ASM Vulkan hidden fixture')
        self.window=W.Config(0x46435757,1,64,0,C.addressof(self.name),len(self.name.value),96,
            C.addressof(self.title),len(self.title.value),96,0,0)
        self.config=(Q*8)();self.reset_config()
        check(api.call('init',self.address)==0,'zeroed Owner4096 init')
    def reset_config(self):
        C.memmove(C.addressof(self.config),struct.pack('<4IQ10I',0x46434b56,1,64,0,C.addressof(self.window),0x402000,2,2,1,6,0,0,0,0,0),64)
    def d(self,at):return U.from_address(self.address+at).value
    def q(self,at):return Q.from_address(self.address+at).value
    def putd(self,at,value):U.from_address(self.address+at).value=value
    def putq(self,at,value):Q.from_address(self.address+at).value=value
    def snapshot(self):return C.string_at(self.address,4096)
    def open(self):
        rc=self.api.call('open',self.address,C.byref(self.config))
        check(rc==0,'actual hardware Vulkan open: '+repr(dict(rc=rc,stage=self.d(28),VkResult=C.c_int32(self.d(32)).value,creation=self.d(36),cleanup=self.d(40))))
        check(self.d(12)==2 and self.d(20)==0 and self.d(228)==1,'ready, non-reentrant, maintenance feature enabled')
        check(self.d(300)in(1,2)and self.d(288)>=0x402000,'real integrated/discrete Vulkan1.2 GPU')
        check(0<self.d(248)<=16 and self.q(120)!=0,'real bounded swapchain')
        return self
    def close(self):
        rc=self.api.call('close',self.address)
        check(rc==0,'close resources: '+repr((rc,self.d(40),self.d(256))))
        check(self.d(12)==4 and self.d(20)==self.d(256)==0,'closed and no pending work')
        check(all(self.q(at)==0 for at in[56,72,80,88,96,104,112,120,128,136,144,152,160,168,176,184,192,200,208]),'every owned loader/device/resource released')
        check(all(self.q(at)==0 for at in range(2112,2368,8))and all(self.d(at)==0 for at in range(2368,2432,4)),'all per-image semaphores/fences closed')
        check(self.d(1932)==4 and self.q(1952)==self.q(1960)==0 and self.d(1944)==0,'embedded HWND/class/module released last')
    def pixel(self,color):
        guard=(Q*6)(0x123456789abcdef0,*([0xa5a5a5a5a5a5a5a5]*4),0x0fedcba987654321)
        rc=self.api.call('clear_read',self.address,color,C.addressof(guard)+8)
        check(rc==0,'GPU transfer/readback failed: '+repr((rc,self.d(32))))
        check(guard[0]==0x123456789abcdef0 and guard[5]==0x0fedcba987654321,'Pixel32 boundary guards')
        values=struct.unpack('<8I',C.string_at(C.addressof(guard)+8,32))
        check(values[:4]==(color,)*4 and values[4:]==(37,2,2,0),'four actual GPU RGBA8 pixels and metadata')
        check(self.d(256)==0 and self.q(176)==0,'readback complete/unmapped')
        return values
    def present(self,color):
        rc=self.api.call('present',self.address,color)
        check(rc==0,'hidden swapchain present: '+repr((rc,self.d(32))))
        check(self.d(256)==0 and all(self.d(at)==0 for at in range(2368,2432,4)),'present maintenance fences completed before return')

def load_inputs(candidate,verification):
    c=json.loads(Path(candidate).read_text());v=json.loads(Path(verification).read_text())
    check(v.get('verified')is True and v.get('complete_COFF_equal')is True and v.get('complete_PE_byte_equal')is True,'production COFF/PE proof')
    check(S.artifact(candidate)==v['candidate'],'exact production candidate')
    check(c['abi']==S.ABI,'current source ABI')
    for ref in c['inputs']:S.checked(ref)
    for unit in c['units']:
        for name in('assembly','object','canonical_assembly','canonical_object'):S.checked(unit[name])
    S.checked(c['actual_image']);S.checked(c['canonical_image'])
    check(len(c['units'])==2 and c['units'][1]['role']=='vulkan-core-context-owner','exact new ASM and unchanged Win32 units')
    return c,v

def build_fixture(out,c):
    out.mkdir();reader=S.module('vulkan_fixture_complete_COFF',ROOT/'scripts/jimage-owner-candidate.py')
    source=ROOT/'tests/fixtures/vulkan_render_owner.asm';source_ref=S.artifact(source)
    production=Path(c['units'][1]['assembly']['path']).read_text()
    site=' call QWORD PTR [rbx+VKR_DISPATCH+296]'
    check(production.count(site)==1,'one exact original vkBindImageMemory call')
    changed=production.replace(site,' call boom_vulkan_fixture_bind')
    changed=changed.replace('EXTERN GetClientRect:PROC','EXTERN GetClientRect:PROC\nEXTERN boom_vulkan_fixture_bind:PROC')
    check(changed.replace(' call boom_vulkan_fixture_bind',site).replace('\nEXTERN boom_vulkan_fixture_bind:PROC','')==production,'partial-open source inverse')
    pairs=[];images=[]
    for variant in('actual','canonical'):
        directory=out/variant;directory.mkdir();fixture=directory/'fixture.obj';S.save(directory/'fixture.asm',source.read_text())
        S.execute([S.TOOLS/'ml64.exe','/nologo','/c','/Fo'+str(fixture),directory/'fixture.asm'],directory/'fixture-assembler.log')
        partial=directory/'partial.asm';S.save(partial,changed);partial_obj=directory/'partial.obj'
        S.execute([S.TOOLS/'ml64.exe','/nologo','/c','/Fo'+str(partial_obj),partial],directory/'partial-assembler.log')
        exports=sorted(S.EXPORTS|{'boom_vulkan_fixture_'+n for n in('configure','wait','map_lost','bind','present_host_OOM','present_device_OOM')})
        libraries=[S.SDK/(n+'.lib')for n in('kernel32','user32')]
        image=directory/'vulkan-test-fixture.dll'
        S.execute([S.TOOLS/'link.exe','/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/INCREMENTAL:NO','/DYNAMICBASE','/NXCOMPAT','/BREPRO','/OUT:'+str(image),
            c['units'][0]['object']['path'],partial_obj,fixture,*libraries,*['/EXPORT:'+n for n in exports]],directory/'linker.log')
        pairs.append([reader.normalized_coff(fixture),reader.normalized_coff(partial_obj)]);images.append(S.artifact(image))
    check(pairs[0]==pairs[1]and Path(images[0]['path']).read_bytes()==Path(images[1]['path']).read_bytes(),'whole test-only ASM/PE inverse')
    check(source_ref==S.artifact(source),'fixture source unchanged')
    return S.save(out/'verification.json',dict(verified=True,whole_COFF_PE_equal=True,source=source_ref,
        production_object=c['units'][1]['object'],partial_open_exact_one_call_replaced=True,all_other_source_exact=True,
        explicit_test_only=True,not_delivery_runtime=True,actual_image=images[0],canonical_image=images[1]))

def worker(candidate,verification,fixture,output):
    c,v=load_inputs(candidate,verification);fv=json.loads(Path(fixture).read_text());S.checked(fv['actual_image'])
    api=Api(c['actual_image']['path']);fault=Api(fv['actual_image']['path'])
    configure=function(fault.dll,'boom_vulkan_fixture_configure',None,P,U,U)
    wait_address=C.cast(getattr(fault.dll,'boom_vulkan_fixture_wait'),P).value
    lost_address=C.cast(getattr(fault.dll,'boom_vulkan_fixture_map_lost'),P).value
    user=C.WinDLL('user32.dll');visible=function(user,'IsWindowVisible',C.c_int,P)
    cases=[];started=time.monotonic()
    def run(name,fn):
        before=api.requests+fault.requests;data=fn()
        cases.append(dict(name=name,requests=api.requests+fault.requests-before,verified=True,details=data))
        Path(output).with_name('progress.json').write_text(json.dumps(cases,indent=2)+'\n')
    def real_pixels():
        o=Owner(api)
        try:
            o.open();check(not visible(o.q(1952)),'native window remains hidden')
            name=C.string_at(o.address+304,256).split(b'\0',1)[0].decode()
            for color in(0xff000000,0xffffffff,0xff3366cc,0x7f0192e4):o.pixel(color)
            for i in range(8):o.present(0xff112233+i)
            check(api.call('pump',o.address,64)==0,'message pump')
            check(o.q(264)==4 and o.q(272)==8,'actual completion counters')
            return dict(device=name,api=o.d(288),device_type=o.d(300),image_count=o.d(248),hidden=True,pixels=16,presents=8,present_fences_waited=True)
        finally:o.close()
    run('real_GPU_pixels_and_maintenance_present',real_pixels)
    def config_guards():
        o=Owner(api)
        try:
            for offset,value in[(0,0),(4,2),(8,63),(12,1),(24,0x400000),(28,1),(32,3),(36,0),(40,1),(44,1),(48,1),(56,1)]:
                o.reset_config();U.from_address(C.addressof(o.config)+offset).value=value
                check(api.call('open',o.address,C.byref(o.config))==87,'invalid config rejected before resources')
                check(o.d(12)==0 and o.q(56)==o.q(72)==o.q(1952)==0,'no partial allocation for rejected config')
            o.reset_config();o.open();o.pixel(0xff907050)
        finally:o.close()
    run('configuration_guards_then_retry',config_guards)
    def identity_thread():
        o=Owner(api).open()
        try:
            before=o.snapshot();results=[]
            def other():
                for n,args in [('open',[C.byref(o.config)]),('present',[0]),('pump',[1]),('close',[])]:results.append(api.call(n,o.address,*args))
            t=threading.Thread(target=other);t.start();t.join(10);check(not t.is_alive(),'wrong-thread bounded join')
            check(results==[1444]*4 and o.snapshot()==before,'wrong thread does not touch owner or GPU')
            clone=(Q*512).from_buffer_copy(before);check(api.call('close',C.addressof(clone))==13,'copied fixed-address owner refused')
            o.putd(20,1);check(api.call('present',o.address,0)==170,'busy entry');o.putd(20,0)
            guard=(Q*4)(*[0xabcdef0123456789]*4)
            check(api.call('clear_read',o.address,0,C.addressof(guard)+1)==87,'unaligned output')
            check(api.call('clear_read',o.address,0,o.address+304)==87,'opaque owner output alias')
            o.pixel(0xff010203)
        finally:o.close()
    run('same_thread_fixed_address_busy_output_guards',identity_thread)
    def repeat_close_open():
        o=Owner(api)
        for _ in range(2):o.open();o.pixel(0xffaabbcc);o.close();check(api.call('close',o.address)==0,'idempotent close')
        check(o.q(280)==2,'same owner reopened after complete close')
    run('idempotent_close_and_reopen',repeat_close_open)
    def partial_failure():
        configure(None,0,1);o=Owner(fault)
        try:
            check(fault.call('open',o.address,C.byref(o.config))==31,'controlled bind failure after real image/memory allocation')
            check(C.c_int32(o.d(32)).value==-2 and o.d(36)==31 and o.d(40)==0 and o.d(12)==4,'failed creation records original result and successful rollback')
            o.close();o.open();o.pixel(0xff654321);o.present(0xff102030)
        finally:o.close();configure(None,0,0)
    run('partial_GPU_creation_failure_rollback_and_retry',partial_failure)
    def pending_submit():
        o=Owner(api).open();old=o.q(1280+47*8)
        try:
            configure(old,1,0);o.putq(1280+47*8,wait_address);pixel=(Q*4)(*[0x8765432187654321]*4)
            check(api.call('clear_read',o.address,0xffabcdef,pixel)==1460,'controlled wait timeout after real GPU submit')
            check(list(pixel)==[0x8765432187654321]*4 and o.d(256)&1,'no output publication; pending submitted work retained')
            check(api.call('present',o.address,0)==170,'pending work blocks new recording')
        finally:o.putq(1280+47*8,old);o.close();configure(None,0,0)
    run('submit_timeout_preserves_resources_and_output',pending_submit)
    def pending_present():
        o=Owner(api).open();old=o.q(1280+47*8)
        try:
            configure(old,3,0);o.putq(1280+47*8,wait_address)
            check(api.call('present',o.address,0xff405060)==1460,'controlled present-fence timeout after real present')
            check(o.d(256)&4 and any(o.d(at)for at in range(2368,2432,4)),'strict pending present completion retained')
            check(o.q(272)==0 and api.call('present',o.address,0)==170,'no false present success or unsafe semaphore reuse')
        finally:o.putq(1280+47*8,old);o.close();configure(None,0,0)
    run('present_fence_timeout_then_real_fence_close',pending_present)
    def present_not_enqueued():
        for error,name in[(-1,'host'),(-2,'device')]:
            o=Owner(api).open();old=o.q(1280+55*8)
            try:
                o.putq(1280+55*8,C.cast(getattr(fault.dll,'boom_vulkan_fixture_present_'+name+'_OOM'),P).value)
                check(api.call('present',o.address,0xff345678)==31,'controlled present OOM after actual completed render submit')
                check(C.c_int32(o.d(32)).value==error and o.d(256)==8,'image remains acquired, no falsely enqueued present')
                check(all(o.d(at)==0 for at in range(2368,2432,4))and o.q(272)==0,'unsubmitted present fence is not waited or counted successful')
                check(api.call('present',o.address,0)==170,'outstanding acquisition blocks further recording')
            finally:o.putq(1280+55*8,old);o.close()
    run('present_host_device_OOM_not_enqueued_close',present_not_enqueued)
    def lost_after_submit():
        o=Owner(api).open();old=o.q(1280+42*8)
        try:
            o.putq(1280+42*8,lost_address);pixel=(Q*4)(*[0x5566778899aabbcc]*4)
            check(api.call('clear_read',o.address,0xffabcdef,pixel)==31,'controlled lost result after real completed submit')
            check(o.d(44)==1 and C.c_int32(o.d(32)).value==-4 and list(pixel)==[0x5566778899aabbcc]*4,'lost result and poisoned output never published')
            check(api.call('present',o.address,0)==5023,'lost owner cannot execute more GPU work')
        finally:o.putq(1280+42*8,old);o.close()
    run('device_lost_result_cleanup_controlled_not_real_loss',lost_after_submit)
    def independent_threads():
        results=[];errors=[]
        def thread_work(index):
            o=None
            try:
                o=Owner(api).open();o.pixel(0xffa00000+index);o.present(0xff00a000+index);results.append(o.d(16))
            except BaseException:errors.append(traceback.format_exc())
            finally:
                if o is not None:o.close()
        ts=[threading.Thread(target=thread_work,args=(i,))for i in range(2)]
        for t in ts:t.start()
        for t in ts:t.join(30)
        check(all(not t.is_alive()for t in ts)and not errors and len(results)==len(set(results))==2,'independent OS-thread owners: '+repr(errors))
        return dict(OS_threads=2,owners=2,shared_GPU_driver_only=True)
    run('two_OS_threads_independent_hidden_owners',independent_threads)
    report=dict(verified=True,production_candidate=S.artifact(candidate),production_verification=S.artifact(verification),production_object=c['units'][1]['object'],
        production_image=c['actual_image'],fixture_verification=S.artifact(fixture),cases=cases,case_count=len(cases),requests=api.requests+fault.requests,
        all_owners_closed=True,real_hardware_GPU=True,real_offscreen_clear_readback=True,real_hidden_surface_swapchain_present=True,
        maintenance1_present_fences=True,queue_idle_not_used_as_present_completion=True,controlled_faults_are_not_real_device_loss=True,
        NoShowWindow_or_desktop_input_or_accounts=True,original_client_rendering=False,full_game_ready=False,elapsed_seconds=time.monotonic()-started)
    S.save(output,report)

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--candidate',type=Path,required=True);parser.add_argument('--verification',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True);parser.add_argument('--validate-inputs-only',action='store_true');parser.add_argument('--worker',action='store_true');parser.add_argument('--fixture',type=Path)
    args=parser.parse_args();c,v=load_inputs(args.candidate,args.verification)
    if args.validate_inputs_only:print(json.dumps(dict(verified=True,candidate=S.artifact(args.candidate),verification=S.artifact(args.verification))));return
    if args.worker:
        worker(args.candidate,args.verification,args.fixture,args.output);return
    out=args.output.resolve();check(any(out.is_relative_to(ROOT/name)for name in('.boom','dist'))and not out.exists(),'fresh project ignored output')
    out.mkdir(parents=True);inputs=[S.artifact(p)for p in[__file__,ROOT/'tests/fixtures/vulkan_render_owner.asm',args.candidate,args.verification]]+c['inputs']
    try:
        fixture=build_fixture(out/'fixture',c);native=out/'verification.json'
        command=[sys.executable,str(Path(__file__).resolve()),'--candidate',str(args.candidate.resolve()),'--verification',str(args.verification.resolve()),'--output',str(native),'--worker','--fixture',fixture['path']]
        S.save(out/'native-command.json',command)
        with(out/'native.log').open('xb')as log:r=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT,timeout=90,creationflags=subprocess.CREATE_NO_WINDOW)
        check(r.returncode==0,'owned native worker failed: '+str(out/'native.log'))
        check(all(S.artifact(ref['path'])==ref for ref in inputs),'native inputs changed')
        result=json.loads(native.read_text());check(result['verified']and result['all_owners_closed'],'native teardown verified')
        print(json.dumps(dict(verification=S.artifact(native),case_count=result['case_count'],requests=result['requests'],inputs_before_after_equal=True)))
        S.save(out/'inputs-before-after.json',dict(verified=True,inputs=inputs,all_equal=True,native_verification=S.artifact(native)))
    except BaseException as error:
        S.save(out/'first-failure.json',dict(error=repr(error),traceback=traceback.format_exc()));raise
if __name__=='__main__':main()
