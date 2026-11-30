"""Exact repaired Vulkan lower with lawful output faults and real cleanup.

Only the isolated fixture's GetProcAddress import provider is substituted.
No production source/instructions/private dispatch cells are patched. No Java
adapter, original game draw or presented-image readback is claimed.
"""
import argparse
import ctypes as C
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import time
import traceback

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    result=importlib.util.module_from_spec(spec);spec.loader.exec_module(result);return result


F=module('repaired_lower_normal_fixture',ROOT/'tests/vulkan_frame_owner_native.py')
S,V=F.S,F.B
P,U,Q,fn,check=F.P,F.U,F.Q,F.function,F.check
ASM=ROOT/'tests/fixtures/vulkan_error_output_owner.asm'
FIXTURE_EXPORTS={'fixture_vo_configure','fixture_vo_fault','fixture_vo_state','GetProcAddress'}
API_INDEX={'Instance':0,'Surface':2,'Device':4,'CommandPool':6,'CommandBuffers':8,
           'Image':9,'Memory':11,'Buffer':13,'Fence':15,'Semaphore':17,'Swapchain':19,
           'Map':21,'Images':23,'Acquire':24}
POISON=0xDEADF00D0BADCAFE
INDEX_POISON=0xBADC0DE


class Api:
    def __init__(self,image):
        self.dll=C.WinDLL(str(image));self.requests=0
        self.base={name:fn(self.dll,S.BASE_PREFIX+name,U,*args)for name,args in
                   dict(init=[P],open=[P,P],close=[P],clear_read=[P,U,P],present=[P,U],pump=[P,U]).items()}
        self.control={name:fn(self.dll,S.CONTROL_PREFIX+name,U,*args)for name,args in
                      dict(init=[P,P],attach=[P],close=[P],child_acquire=[P,P,U],child_release=[P,Q],
                           begin=[P,Q,P,U],end=[P,Q],abort=[P,Q],status=[P,P,U],pump=[P,U]).items()}
        self.state=(C.c_ubyte*512).in_dll(self.dll,'fixture_vo_state')
        self.configure=fn(self.dll,'fixture_vo_fault',None,U,U,C.c_int32,U)
        system=C.WinDLL('kernel32.dll')
        fn(self.dll,'fixture_vo_configure',None,P)(C.cast(system.GetProcAddress,P).value)

    def call(self,name,*args):
        self.requests+=1;return self.control[name](*args)

    def base_call(self,name,*args):
        self.requests+=1;return self.base[name](*args)

    def d(self,offset):return U.from_address(C.addressof(self.state)+offset).value
    def q(self,offset):return Q.from_address(C.addressof(self.state)+offset).value

    def fault(self,name=None,nth=1,result=-1,mode=1):
        self.configure(API_INDEX[name]+1 if name else 0,nth,result,mode)

    def no_invalid_release(self):
        check([self.d(offset)for offset in (16,20,24,36)]==[0,0,0,0],
              'no invalid Destroy/Free/Unmap/device use or fixture ledger overflow')

    def closed(self):
        self.no_invalid_release()
        check(self.d(28)==self.d(32)==0,'all actual tracked Vulkan resources and mappings released')

    def injected(self,base,*,poison=True,temporary=True):
        check(self.d(12)==1,'exact selected command/ordinal failed once')
        pointer=self.q(64);check(pointer!=0,'actual API output address observed')
        inside=base.address<=pointer<base.address+4096
        check(inside is (not temporary),'error output temporary/guarded-direct domain')
        check(self.q(72)==(POISON if poison else 0),'lawful error output value (CommandBuffers=NULL)')
        self.no_invalid_release()


def inputs(candidate,verification):
    c=json.loads(Path(candidate).read_bytes());v=json.loads(Path(verification).read_bytes())
    check(v['verified']and v['complete_COFF_equal']and v['complete_PE_byte_equal']and
          v['inputs_before_after_equal']and v['candidate']==S.artifact(candidate),'production source/COFF/PE authority')
    check(c['schema']=='ASM_vulkan_repaired_frame_owner_v2_candidate'and c['abi']==S.ABI,
          'explicit repaired ABI2 combined candidate')
    check(c['legacy_signatures']is True and c['old_combined_object_linked']is False and
          c['old_Win32_object_reused']is True,'one repaired combined object, unchanged Win32')
    check([unit['role']for unit in c['units']]==['vulkan-graphics-frame-owner-v2','win32-hidden-window-owner'],
          'exact two production units')
    direct=[S.artifact(p)for p in (__file__,ASM,F.__file__,F.W.__file__,S.__file__,V.__file__,candidate,verification)]
    for unit in c['units']:
        direct += [unit[key]for key in ('assembly','object','canonical_assembly','canonical_object')]
    direct += [c[key]for key in ('source_handoff','source_inverse','sidecar_physical','actual_image','canonical_image')]
    for ref in direct:S.checked(ref)
    return c,direct


def build_fixture(out,c):
    out.mkdir()
    reader=module('repaired_fixture_complete_COFF',ROOT/'scripts/jimage-owner-candidate.py')
    before=S.artifact(ASM);rows=[];images=[];commands=[]
    for mode in ('actual','canonical'):
        directory=out/mode;directory.mkdir()
        assembly,obj,image=directory/'fixture.asm',directory/'fixture.obj',directory/'vulkan-output-native.dll'
        S.save(assembly,ASM.read_text())
        V.execute([V.TOOLS/'ml64.exe','/nologo','/c','/Fo'+str(obj),assembly],directory/'assembler.log')
        key='object'if mode=='actual'else'canonical_object'
        exports=S.EXPORTS|S.LEGACY_EXPORTS|FIXTURE_EXPORTS
        command=[V.TOOLS/'link.exe','/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB',
                 '/INCREMENTAL:NO','/DYNAMICBASE','/NXCOMPAT','/BREPRO','/OUT:'+str(image),
                 *[unit[key]['path']for unit in c['units']],obj,
                 *[V.SDK/(name+'.lib')for name in ('kernel32','user32')],
                 *['/EXPORT:'+name for name in sorted(exports)]]
        commands.append(S.save(directory/'link-command.json',[str(value)for value in command]))
        V.execute(command,directory/'linker.log')
        rows.append(dict(assembly=S.artifact(assembly),object=S.artifact(obj),facts=reader.normalized_coff(obj)))
        images.append(S.artifact(image))
    check(rows[0]['facts']==rows[1]['facts']and Path(images[0]['path']).read_bytes()==Path(images[1]['path']).read_bytes(),
          'complete fixture COFF/PE byte equality')
    check(before==S.artifact(ASM),'fixture source unchanged')
    return S.save(out/'verification.json',dict(verified=True,complete_COFF_equal=True,complete_PE_equal=True,
        production_object=c['units'][0]['object'],production_object_unmodified=True,
        production_units=c['units'],helper_source=before,
        actual_unit={k:v for k,v in rows[0].items()if k!='facts'},
        canonical_unit={k:v for k,v in rows[1].items()if k!='facts'},
        actual_image=images[0],canonical_image=images[1],link_commands=commands,
        private_owner_dispatch_writes=False,production_instructions_patched=False,
        explicit_link_time_GetProcAddress_provider=True,
        arbitrary_poison_not_used_for_CommandBuffers_descriptors_or_pipelines=True))


def checked_fixture(path,c):
    f=json.loads(Path(path).read_bytes())
    check(f['verified']and f['complete_COFF_equal']and f['complete_PE_equal']and
          f['production_object']==c['units'][0]['object']and f['production_units']==c['units'],
          'exact current fixture/production pair')
    check(f['helper_source']==S.artifact(ASM)and f['production_object_unmodified']and
          not f['private_owner_dispatch_writes']and not f['production_instructions_patched'],
          'current fixture source, no production patch')
    for ref in (f['helper_source'],f['actual_image'],f['canonical_image'],*f['link_commands']):S.checked(ref)
    for key in ('actual_unit','canonical_unit'):
        for ref in f[key].values():S.checked(ref)
    return f


def worker(candidate,verification,fixture,output,smoke=False):
    started=time.monotonic();c,direct=inputs(candidate,verification);f=checked_fixture(fixture,c)
    direct += [S.artifact(fixture)]
    api=Api(f['actual_image']['path']);cases=[];bases=[];attachments=[]
    image_count=0
    def new_base():
        b=F.Base(api);bases.append(b);return b
    def run(name,body):
        before=api.requests;details=body()or{}
        api.closed()
        cases.append(dict(case=name,verified=True,requests=api.requests-before,**details))
        print(json.dumps(dict(case=name,verified=True)),flush=True)
    def close(b):
        b.close();api.closed()
    def real_success():
        nonlocal image_count
        b=new_base();api.fault();b.open();image_count=F.dword(b.address,248)
        check(1<=image_count<=16,'real bounded swapchain image count')
        pixels=F.Guarded(32)
        check(api.base_call('clear_read',b.address,0x7F3D91E7,pixels.address)==0,'real GPU transfer and coherent map/read')
        pixels.guards();check(pixels.bytes()[:4]==bytes([0xE7,0x91,0x3D,0x7F]),'actual RGBA readback')
        check(api.base_call('present',b.address,0xFF003366)==0,'real per-image semaphore/maintenance fence present')
        close(b)
        b.open();close(b)
        return dict(swapchain_images=image_count,real_clear_read_present=True,real_reopen=True)
    def map_failure():
        b=new_base();api.fault();b.open();pixels=F.Guarded(32);before=pixels.bytes()
        api.fault('Map',result=-5)
        check(api.base_call('clear_read',b.address,0x11223344,pixels.address)==31,'legitimate failed Map')
        check(pixels.bytes()==before and F.qword(b.address,176)==0,'failed Map publishes neither pointer nor pixels')
        api.injected(b)
        api.fault();check(api.base_call('clear_read',b.address,0x778899AA,pixels.address)==0,'same-owner real map retry')
        close(b)
        return dict(no_failed_Unmap=True,pixels_unchanged_on_error=True,real_retry=True)
    try:
        run('real_lower_clear_read_present_and_reopen',real_success)
        if smoke:
            run('Map_error_poison_no_publication_Unmap_then_real_retry',map_failure)
        else:
            scenarios=[('Instance',1),('Surface',1),('Device',1),('CommandPool',1),('CommandBuffers',1),
                       ('Image',1),('Memory',1),('Memory',2),('Buffer',1),('Fence',1),('Fence',2),
                       ('Fence',3),('Fence',2+image_count),('Semaphore',1),('Semaphore',2),
                       ('Semaphore',1+image_count),('Swapchain',1)]
            for name,nth in scenarios:
                def failure(name=name,nth=nth):
                    b=new_base();api.fault(name,nth)
                    check(api.base_call('open',b.address,b.config)==31,'selected legal Create/Allocate error '+name)
                    api.injected(b,poison=name!='CommandBuffers')
                    close(b)
                    return dict(command=name,occurrence=nth,error_output='NULL'if name=='CommandBuffers'else'nonzero poison',
                                invalid_cleanup_calls=0,real_successful_resources_released=True)
                run('open_error_'+name+'_'+str(nth),failure)
            run('Map_error_poison_no_publication_Unmap_then_real_retry',map_failure)
            def query_failure():
                b=new_base();api.fault('Images')
                check(api.base_call('open',b.address,b.config)==31,'query runtime error')
                api.injected(b)
                count=api.q(80);check(count and not b.address<=count<b.address+4096,'query count temporary')
                check(all(F.qword(b.address,1080+i*8)!=POISON for i in range(16)), 'borrowed poison never becomes owner image list')
                close(b)
                return dict(borrowed_image_not_individually_destroyed=True)
            run('GetSwapchainImages_error_count_and_array_poison',query_failure)
            def incomplete():
                b=new_base();api.fault('Images',result=5,mode=2)
                check(api.base_call('open',b.address,b.config)==31 and F.dword(b.address,32)==5,'actual real partial query returns INCOMPLETE and remains finite rejection')
                check(api.d(12)==1,'one real partial query')
                close(b)
                return dict(real_partial_results_not_poison=True)
            run('GetSwapchainImages_actual_INCOMPLETE_reject',incomplete)
            def acquire_error(timeout=False):
                b=new_base();api.fault();b.open();index=F.dword(b.address,260)
                before=[api.d(at)for at in (40,44,48,52)]
                api.fault('Acquire',result=2 if timeout else -1,mode=0 if timeout else 1)
                check(api.base_call('present',b.address,0xFFAABBCC)==(1460 if timeout else 31),'acquire error classification')
                check(F.dword(b.address,260)==index and F.dword(b.address,256)==0,'failed base Acquire does not publish an index or pending work')
                check([api.d(at)for at in (40,44,48,52)]==before,'no submit/present/release/fence wait after failed Acquire')
                check(api.d(12)==1,'one controlled Acquire result')
                close(b)
                return dict(timeout=timeout,queue_work_after_failure=False)
            run('base_Acquire_error_poison_guard',acquire_error)
            run('base_Acquire_timeout_untouched_output',lambda:acquire_error(True))
            def sidecar_error():
                b=new_base();api.fault();b.open();side=F.Sidecar(api,b);snapshot=side.acquire()
                child=F.qword(snapshot.address,24);attachments.append((side,child))
                before=[api.d(at)for at in (40,44,48,52)]
                api.fault('Acquire')
                side.begin(child,31)
                check(api.d(12)==1 and b.address<=api.q(64)<b.address+4096,'unchanged sidecar direct borrowed index output observed')
                check(F.dword(b.address,260)==INDEX_POISON,'legitimate nonowning scalar poison is retained but guarded')
                status=side.status();check(status['phase']==0 and status['frame']==0 and status['image']==0xFFFFFFFF,'status reports idle sidecar index, never base poison')
                side.abort(child)
                check([api.d(at)for at in (40,44,48,52)]==before,'status/abort did not submit, present, release or wait on failed acquire')
                api.fault();side.begin(child);side.abort(child)
                side.release(child);side.close();attachments.remove((side,child));close(b)
                return dict(sidecar_source_unchanged=True,guarded_direct_D260_not_owned_handle=True,real_begin_abort_retry=True)
            run('vf_begin_error_index_status_abort_and_real_retry',sidecar_error)
        check(all(F.dword(b.address,12)==4 for b in bases),'all native owners closed')
        check(not attachments,'all child leases and sidecars closed')
        api.closed()
        for ref in direct:S.checked(ref)
        report=dict(verified=True,production_candidate=S.artifact(candidate),production_verification=S.artifact(verification),
                    production_object=c['units'][0]['object'],fixture_verification=S.artifact(fixture),
                    actual_fixture_PE=f['actual_image'],cases=cases,case_count=len(cases),requests=sum(case['requests']for case in cases),
                    all_owners_closed=True,all_tracked_real_resources_released=True,all_real_mappings_released=True,
                    invalid_Destroy_Free_Unmap_or_device_calls=0,inputs=direct,inputs_before_after_equal=True,
                    no_production_source_instruction_or_private_dispatch_patch=True,
                    command_buffer_failure_all_NULL=True,descriptor_pipeline_poison_injection=False,
                    presented_pixels_read_back=False,original_Java_draw=False,full_game_ready=False,
                    ML_production_repeated=False,elapsed_seconds=time.monotonic()-started)
        S.save(output,report)
    except BaseException as error:
        observations=dict(error=repr(error),traceback=traceback.format_exc(),fixture_state=bytes(api.state).hex(),cases=cases)
        for side,child in reversed(attachments):
            try:side.abort(child);side.release(child);side.close()
            except BaseException as cleanup:observations.setdefault('cleanup_errors',[]).append(repr(cleanup))
        for b in reversed(bases):
            try:b.close()
            except BaseException as cleanup:observations.setdefault('cleanup_errors',[]).append(repr(cleanup))
        S.save(Path(output).with_name('worker-first-failure.json'),observations)
        raise


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('candidate','verification','output'):parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--fixture',type=Path);parser.add_argument('--reuse-fixture',type=Path)
    parser.add_argument('--worker',action='store_true');parser.add_argument('--smoke',action='store_true')
    parser.add_argument('--validate-inputs-only',action='store_true')
    args=parser.parse_args();c,direct=inputs(args.candidate,args.verification)
    if args.validate_inputs_only:
        if args.fixture:checked_fixture(args.fixture,c)
        print(json.dumps(dict(verified=True,native_executed=False,inputs=direct)));return
    if args.worker:
        worker(args.candidate,args.verification,args.fixture,args.output,args.smoke);return
    out=args.output.resolve()
    check(any(out.is_relative_to(ROOT/name)for name in ('.boom','dist'))and not out.exists(),'fresh isolated output')
    out.mkdir(parents=True)
    try:
        if args.reuse_fixture:
            checked_fixture(args.reuse_fixture,c);fixture=S.artifact(args.reuse_fixture)
        else:fixture=build_fixture(out/'fixture',c)
        command=[sys.executable,str(Path(__file__).resolve()),'--candidate',str(args.candidate.resolve()),
                 '--verification',str(args.verification.resolve()),'--fixture',fixture['path'],
                 '--output',str(out/'verification.json'),'--worker']+(['--smoke']if args.smoke else[])
        S.save(out/'native-command.json',command)
        with (out/'native.log').open('xb')as stream:
            process=subprocess.Popen(command,stdout=stream,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW)
            S.save(out/'owned-native.json',dict(pid=process.pid,timeout_seconds=90))
            try:status=process.wait(timeout=90)
            except subprocess.TimeoutExpired:
                process.kill();process.wait();raise
        check(status==0,'owned Native worker failed: '+str(out/'native.log'))
        for ref in direct:S.checked(ref)
        result=json.loads((out/'verification.json').read_bytes())
        check(result['verified']and result['all_owners_closed'],'complete actual resource closure')
        S.save(out/'inputs-before-after.json',dict(verified=True,inputs=direct,all_equal=True))
        print(json.dumps(dict(verification=S.artifact(out/'verification.json'),case_count=result['case_count'],requests=result['requests'])))
    except BaseException as error:
        S.save(out/'first-failure.json',dict(error=repr(error),traceback=traceback.format_exc()));raise


if __name__=='__main__':main()
