"""Own hidden HWNDs only: real core GL pixels plus ASM lifecycle fault injection."""
import argparse
import ctypes as C
import hashlib
import importlib.util
import json
import os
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
S=module('formal_WGL_owner_source',ROOT/'scripts/wgl-context-owner-source.py')
W=module('formal_WGL_window_fixture_types',ROOT/'tests/win32_window_owner_native.py')
def check(value,message):
    if not value:raise AssertionError(message)
def function(dll,name,result,*args):
    call=getattr(dll,name);call.restype=result;call.argtypes=args;return call

class Api:
    def __init__(self,image):
        self.dll=C.WinDLL(str(image));self.requests=0
        self.functions={
            'init':function(self.dll,'boom_wgl_context_owner_init',U,P),
            'open':function(self.dll,'boom_wgl_context_owner_open',U,P,P),
            'clear_read':function(self.dll,'boom_wgl_context_owner_clear_read',U,P,U,P),
            'swap':function(self.dll,'boom_wgl_context_owner_swap',U,P),
            'pump':function(self.dll,'boom_wgl_context_owner_pump',U,P,U),
            'close':function(self.dll,'boom_wgl_context_owner_close',U,P)}
    def call(self,name,*args):self.requests+=1;return self.functions[name](*args)

class Owner:
    def __init__(self,api):
        self.api=api;self.storage=(Q*64)();self.address=C.addressof(self.storage)
        self.name=C.create_unicode_buffer('Boom_ASM_WGL_'+uuid4().hex)
        self.title=C.create_unicode_buffer('ASM owned hidden WGL fixture')
        self.window=W.Config(0x46435757,1,64,0,C.addressof(self.name),len(self.name.value),128,
            C.addressof(self.title),len(self.title.value),96,0,0)
        self.config=(Q*12)();self.set_config()
        check(api.call('init',self.address)==0,'zero Owner512 initialization')
    def set_config(self,major=3,minor=2,profile=1,flags=2):
        raw=struct.pack('<4IQ8I5Q',0x46434757,1,96,0,C.addressof(self.window),major,minor,profile,flags,24,8,24,8,0,0,0,0,0)
        C.memmove(C.addressof(self.config),raw,96)
    def d(self,offset):return U.from_address(self.address+offset).value
    def q(self,offset):return Q.from_address(self.address+offset).value
    def putq(self,offset,value):Q.from_address(self.address+offset).value=value
    def snapshot(self):return C.string_at(self.address,512)
    def open(self):
        rc=self.api.call('open',self.address,C.byref(self.config))
        check(rc==0,'real hardware core context creation failed: '+repr(dict(status=rc,stage=self.d(28),creation=self.d(32),cleanup=self.d(36))))
        return self
    def close(self):
        rc=self.api.call('close',self.address)
        check(rc==0,'same-thread GL/DC/window cleanup failed: '+repr((rc,self.d(28),self.d(36))))
        check(self.d(12)==4 and self.d(20)==0,'closed owner not busy')
        check(all(self.q(at)==0 for at in(56,64,72,80,128,136,144,152)),'all owned resource handles and driver pointers cleared')
        check(self.d(332)==4 and self.q(352)==self.q(360)==self.d(344)==0,'embedded Win32 owner is closed without HWND/class/module')
    def pixel(self,rgba):
        guards=(Q*3)(0x1122334455667788,0xa5a5a5a5a5a5a5a5,0x8877665544332211)
        rc=self.api.call('clear_read',self.address,rgba,C.addressof(guards)+8)
        check(rc==0,'actual GL clear/readback: '+repr((rc,self.d(180))))
        check(guards[0]==0x1122334455667788 and guards[2]==0x8877665544332211,'Pixel8 output guards')
        check(guards[1]>>32==0,'Pixel8 reserved DWORD zero')
        pixel=guards[1]&0xffffffff
        check(all(abs(((pixel>>shift)&255)-((rgba>>shift)&255))<=1 for shift in(0,8,16,24)),
            'real RGBA8 framebuffer pixels differ: '+hex(pixel)+' expected '+hex(rgba))
        return pixel

def failure_fixture_source():
    return '''option casemap:none
EXTERN SetLastError:PROC
PUBLIC fixture_wgl_fail_once
PUBLIC wglDeleteContext
PUBLIC ReleaseDC
PUBLIC fixture_wgl_delete_calls
PUBLIC fixture_wgl_release_calls
.data
real_delete QWORD 0
real_release QWORD 0
fail_delete DWORD 0
fail_release DWORD 0
fixture_wgl_delete_calls DWORD 0
fixture_wgl_release_calls DWORD 0
.code
fixture_wgl_fail_once PROC
 mov QWORD PTR [real_delete],rcx
 mov QWORD PTR [real_release],rdx
 mov DWORD PTR [fail_delete],r8d
 mov DWORD PTR [fail_release],r9d
 ret
fixture_wgl_fail_once ENDP
wglDeleteContext PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 inc DWORD PTR [fixture_wgl_delete_calls]
 cmp DWORD PTR [fail_delete],0
 je fixture_delete_real
 mov DWORD PTR [fail_delete],0
 mov ecx,31
 call SetLastError
 xor eax,eax
 add rsp,40
 ret
fixture_delete_real:
 add rsp,40
 jmp QWORD PTR [real_delete]
wglDeleteContext ENDP
ReleaseDC PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 inc DWORD PTR [fixture_wgl_release_calls]
 cmp DWORD PTR [fail_release],0
 je fixture_release_real
 mov DWORD PTR [fail_release],0
 mov ecx,31
 call SetLastError
 xor eax,eax
 add rsp,40
 ret
fixture_release_real:
 add rsp,40
 jmp QWORD PTR [real_release]
ReleaseDC ENDP
END
'''

def build_failure_fixture(candidate,out):
    reader=S.module('WGL_fault_complete_COFF',ROOT/'scripts/jimage-owner-candidate.py')
    images=[];facts=[]
    for variant in('actual','canonical'):
        directory=out/variant;directory.mkdir(parents=True)
        asm=directory/'fixture.asm';obj=directory/'fixture.obj';image=directory/'wgl-failure-fixture.dll'
        S.save(asm,failure_fixture_source())
        S.execute([S.TOOLS/'ml64.exe','/nologo','/c','/Fo'+str(obj),asm],directory/'assembler.log')
        facts.append(reader.normalized_coff(obj))
        objects=[Path(u['object']['path'])for u in candidate['units']]
        command=[S.TOOLS/'link.exe','/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/INCREMENTAL:NO','/DYNAMICBASE','/NXCOMPAT','/BREPRO','/OUT:'+str(image),*objects,obj,
            *[S.SDK/(name+'.lib')for name in('kernel32','user32','gdi32','opengl32')]]
        command+=['/EXPORT:'+name for name in sorted(S.EXPORTS|{'fixture_wgl_fail_once','fixture_wgl_delete_calls','fixture_wgl_release_calls'})]
        S.execute(command,directory/'linker.log');images.append(S.artifact(image))
    check(facts[0]==facts[1],'fault-controller actual/canonical complete COFF')
    check(Path(images[0]['path']).read_bytes()==Path(images[1]['path']).read_bytes(),'fault fixture actual/canonical complete PE')
    proof=S.save(out/'verification.json',dict(verified=True,complete_COFF_equal=True,complete_PE_byte_equal=True,production_units=candidate['units'],
        image=images[0],canonical_image=images[1],failure_controller_ASM_only=True,production_objects_not_recompiled=True))
    return images[0],proof

def native_cases(image,failure_image):
    user,kernel,gl=C.WinDLL('user32'),C.WinDLL('kernel32'),C.WinDLL('opengl32')
    current=function(gl,'wglGetCurrentContext',P);current_dc=function(gl,'wglGetCurrentDC',P)
    make_current=function(gl,'wglMakeCurrent',C.c_int,P,P);create_legacy=function(gl,'wglCreateContext',P,P);delete_context=function(gl,'wglDeleteContext',C.c_int,P)
    visible=function(user,'IsWindowVisible',C.c_int,P);is_window=function(user,'IsWindow',C.c_int,P)
    osid=function(kernel,'GetCurrentThreadId',U)
    api=Api(image);bad=Api(failure_image)
    configure=function(bad.dll,'fixture_wgl_fail_once',None,P,P,U,U)
    real_delete=C.cast(getattr(gl,'wglDeleteContext'),P).value;real_release=C.cast(getattr(user,'ReleaseDC'),P).value
    configure(real_delete,real_release,0,0)
    results=[]
    def case(name,body):
        before=api.requests+bad.requests;details=body()or{}
        check(not current()and not current_dc(),'no current context/DC left after case '+name)
        row=dict(case=name,verified=True,requests=api.requests+bad.requests-before,**details);results.append(row);print(json.dumps(row),flush=True)

    def headers():
        check(api.call('init',0)==87,'null owner rejects')
        data=(Q*65)();before=bytes(data);check(api.call('init',C.addressof(data)+1)==87 and bytes(data)==before,'misaligned owner unchanged')
        owner=Owner(api);before=owner.snapshot();check(api.call('init',owner.address)==87 and owner.snapshot()==before,'double init rejects without mutation')
        moved=(Q*64).from_buffer_copy(owner.snapshot());before=bytes(moved)
        check(api.call('close',C.addressof(moved))==13 and bytes(moved)==before,'moved native owner rejects')
        owner.close();owner.close()
        return dict(fixed_address=True,duplicate_close=True)
    case('native_header_and_fixed_address_guards',headers)

    def pixels():
        owner=Owner(api);hwnd=0
        try:
            owner.open();hwnd=owner.q(128)
            check(is_window(hwnd)and not visible(hwnd),'own HWND remains initially hidden')
            check(owner.d(16)==osid()and owner.d(88)>=3 and (owner.d(88),owner.d(92))>=(3,2),'actual GL version satisfies request')
            check(owner.d(96)==1 and owner.d(100)&1 and not(owner.d(208)&0x40),'real core+forward, hardware PFD, no generic fallback')
            check(current()==owner.q(72)and current_dc()==owner.q(56)and not owner.q(64),'sole final core context current, bootstrap deleted')
            strings={key:C.string_at(owner.q(offset)).decode('ascii','replace')[:256]for key,offset in(('vendor',136),('renderer',144),('version',152))}
            values=[owner.pixel(color)for color in(0xff0000ff,0xff00ff00,0xffff0000,0x7f331180)]
            check(api.call('swap',owner.address)==0 and api.call('swap',owner.address)==0,'actual double-buffer SwapBuffers')
            check(api.call('pump',owner.address,16)==0,'own HWND message pumping')
            check(not visible(hwnd),'render/swap/pump never shows window')
            info=dict(GL_major=owner.d(88),GL_minor=owner.d(92),profile=owner.d(96),context_flags=owner.d(100),PFD_flags=owner.d(208),
                pixels=values,swaps=owner.q(160),clear_reads=owner.q(168),**strings)
        finally:owner.close()
        check(not is_window(hwnd),'actual HWND destroyed')
        owner.close();return info
    case('real_hardware_core_clear_readback_swap_and_close',pixels)

    def busy_open():
        first=Owner(api).open();second=Owner(api)
        try:
            before=second.snapshot();check(api.call('open',second.address,C.byref(second.config))==170 and second.snapshot()==before,'existing current context never stolen')
            check(current()==first.q(72)and current_dc()==first.q(56),'current owner retained')
        finally:first.close();second.close()
    case('open_refuses_existing_current_context',busy_open)

    def wrong_thread():
        owner=Owner(api).open();before=owner.snapshot();observed=[]
        def worker():
            pixel=Q(0xa5a5a5a5a5a5a5a5)
            observed.extend([api.call('clear_read',owner.address,0,C.byref(pixel)),api.call('swap',owner.address),api.call('pump',owner.address,1),api.call('close',owner.address)])
            observed.append(pixel.value);observed.append(current())
        try:
            thread=threading.Thread(target=worker);thread.start();thread.join(20)
            check(not thread.is_alive()and observed[:4]==[1444]*4 and observed[4]==0xa5a5a5a5a5a5a5a5 and not observed[5],'all APIs reject the other real OS thread')
            check(owner.snapshot()==before and current()==owner.q(72),'cross-thread rejection does not mutate owner/context')
        finally:owner.close()
    case('different_OS_thread_rejected_without_mutation',wrong_thread)

    def foreign():
        owner=Owner(api).open();foreign=0
        try:
            foreign=create_legacy(owner.q(56));check(foreign,'own negative-only foreign-context fixture')
            check(make_current(owner.q(56),foreign),'make only the fixture context current')
            pixel=Q(0xa5a5a5a5a5a5a5a5)
            check(api.call('clear_read',owner.address,0,C.byref(pixel))==170 and pixel.value==0xa5a5a5a5a5a5a5a5,'no rendering into foreign context')
            check(api.call('swap',owner.address)==170 and api.call('pump',owner.address,1)==170,'ready operations check foreign current')
            check(api.call('close',owner.address)==170 and current()==foreign,'close leaves foreign context current and resources retained')
            check(owner.d(12)==5 and owner.d(124)==16 and owner.q(72)and owner.q(56)and owner.q(128),'foreign failure preserves retryable resource chain')
            check(make_current(owner.q(56),owner.q(72))and delete_context(foreign),'restore own final context and delete only fixture context')
            foreign=0
        finally:
            if foreign:
                make_current(owner.q(56),owner.q(72));delete_context(foreign)
            owner.close()
        return dict(foreign_legacy_context_is_only_a_negative_guard_fixture=True,cleanup_retry=True)
    case('foreign_current_preserved_during_render_and_close',foreign)

    def unbound():
        owner=Owner(api).open()
        try:
            check(make_current(None,None),'explicitly unbind only own context')
            check(api.call('swap',owner.address)==170,'no operation silently rebinds')
        finally:owner.close()
    case('close_unbound_own_context_without_rebinding',unbound)

    def bad_version():
        owner=Owner(api);owner.set_config(9,9)
        try:
            rc=api.call('open',owner.address,C.byref(owner.config))
            check(rc and owner.d(32)==rc and owner.d(120)==10,'real unsupported target version fails, never accepts bootstrap')
            check(owner.d(12)==4 and not owner.d(36)and all(not owner.q(at)for at in(56,64,72,128)),'real version failure fully rolls back')
            owner.set_config();owner.open();owner.pixel(0xff332211)
        finally:owner.close()
        return dict(real_driver_creation_failure=True,retry_uses_new_HWND_and_one_pixel_format=True)
    case('unsupported_version_rolls_back_and_same_owner_reopens',bad_version)

    def guards():
        owner=Owner(api)
        try:
            for offset,value in((0,0),(4,2),(8,88),(24,2),(28,99),(32,2),(36,0),(40,0),(56,1)):
                owner.set_config();U.from_buffer(owner.config,offset).value=value;before=owner.snapshot()
                check(api.call('open',owner.address,C.byref(owner.config))==87 and owner.snapshot()==before,'invalid Config96 guard at'+str(offset))
            owner.set_config();owner.open();before=owner.snapshot()
            check(api.call('clear_read',owner.address,0,owner.address+176)==87 and owner.snapshot()==before,'Pixel8 cannot alias Owner512')
            hdc=owner.q(56);owner.putq(56,0);before=owner.snapshot()
            check(api.call('swap',owner.address)==170 and owner.snapshot()==before,'same RC with wrong DC identity rejects')
            owner.putq(56,hdc)
        finally:
            if owner.d(12)==2 and not owner.q(56):owner.putq(56,hdc)
            owner.close()
        return dict(config_guards=9,output_alias_guard=True,HDC_identity_guard=True)
    case('source_ABI_config_output_and_DC_guards',guards)

    def fail_delete():
        configure(real_delete,real_release,0,0);owner=Owner(bad).open()
        try:
            rc=owner.q(72);dc=owner.q(56);hwnd=owner.q(128)
            configure(real_delete,real_release,1,0)
            check(bad.call('close',owner.address)==31 and owner.d(12)==5 and owner.d(124)==17,'failed real release boundary records retry state')
            check(owner.q(72)==rc and owner.q(56)==dc and is_window(hwnd),'failed HGLRC delete retains DC/window')
            check(make_current(dc,rc),'undeleted core context is still a real usable handle')
            owner.close();owner.close()
        finally:configure(real_delete,real_release,0,0);owner.close()
        return dict(failure_controller_ASM=True,real_same_HGLRC_survived_failed_delete=True,cleanup_retry=True)
    case('failed_HGLRC_delete_retains_resources_and_retries',fail_delete)

    def fail_release():
        configure(real_delete,real_release,0,0);owner=Owner(bad).open()
        try:
            dc,hwnd=owner.q(56),owner.q(128);configure(real_delete,real_release,0,1)
            check(bad.call('close',owner.address)==31 and owner.d(12)==5 and owner.d(124)==19,'failed ReleaseDC recorded')
            check(not owner.q(72)and not owner.q(64)and owner.q(56)==dc and owner.q(128)==hwnd and is_window(hwnd),'DC failure never destroys HWND before ReleaseDC succeeds')
            owner.close();owner.close()
        finally:configure(real_delete,real_release,0,0);owner.close()
        return dict(failure_controller_ASM=True,HDC_before_HWND=True,cleanup_retry=True)
    case('failed_ReleaseDC_retains_HWND_and_retries',fail_release)

    def parallel():
        errors=[];ids=[];lock=threading.Lock()
        def worker(color):
            owner=None
            try:
                owner=Owner(api).open();owner.pixel(color)
                check(api.call('swap',owner.address)==0,'thread-local real swap')
                with lock:ids.append(osid())
            except BaseException as error:
                with lock:errors.append(repr(error))
            finally:
                if owner is not None:
                    try:owner.close()
                    except BaseException as error:
                        with lock:errors.append(repr(error))
        threads=[threading.Thread(target=worker,args=(color,))for color in(0xff661122,0xff225566)]
        for thread in threads:thread.start()
        for thread in threads:thread.join(30)
        check(not errors and not any(t.is_alive()for t in threads)and len(set(ids))==2,'two real OS threads own independent hidden contexts '+repr(errors))
        return dict(OS_thread_ids=ids,independent_owners=True)
    case('two_OS_threads_independent_context_owners',parallel)
    return results,api.requests+bad.requests

def validate(args):
    cref=S.artifact(args.candidate);candidate=json.loads(Path(args.candidate).read_bytes())
    vref=S.artifact(args.verification);verification=json.loads(Path(args.verification).read_bytes())
    check(verification['verified']and verification['candidate']==cref and verification['complete_COFF_equal']and verification['complete_PE_byte_equal'],'complete exact production proof required')
    check(candidate['abi']==S.ABI and candidate['unchanged_Win32_owner_source'],'native ABI/source identity')
    for ref in candidate['inputs']:S.checked(ref)
    S.checked(candidate['actual_image']);S.checked(candidate['canonical_image'])
    check(Path(candidate['actual_image']['path']).read_bytes()==Path(candidate['canonical_image']['path']).read_bytes(),'paired production PE identity')
    return cref,candidate,vref

def worker(args):
    out=args.output.resolve();check(any(out.is_relative_to(ROOT/name)for name in('.boom','dist'))and not out.exists(),'fresh project native output')
    out.mkdir(parents=True);started=time.monotonic();results=[]
    try:
        cref,candidate,vref=validate(args)
        fixture_image,fixture_proof=build_failure_fixture(candidate,out/'failure-fixture')
        refs=[S.artifact(path)for path in(__file__,S.__file__,W.__file__,ROOT/'scripts/win32-window-owner-source.py',S.TOOLS/'ml64.exe',S.TOOLS/'link.exe')]
        refs.extend([cref,vref,candidate['actual_image'],fixture_image,fixture_proof])
        results,requests=native_cases(candidate['actual_image']['path'],fixture_image['path'])
        check(all(S.artifact(ref['path'])==ref for ref in refs),'native test input changed')
        proof=S.save(out/'verification.json',dict(verified=True,production_candidate=cref,production_verification=vref,production_units=candidate['units'],
            actual_image=candidate['actual_image'],failure_fixture_verification=fixture_proof,cases=results,case_count=len(results),requests=requests,
            all_owned_contexts_DCs_HWNDs_closed=True,all_OS_threads_joined=True,foreign_current_contexts_preserved=True,
            actual_hardware_core_context_tested=True,clear_readback_and_swap_real=True,no_ShowWindow_or_desktop_input=True,
            software_or_legacy_fallback_accepted=False,GLFW_or_JavaGC_or_original_client_rendering_integrated=False,full_game_ready=False,
            inputs=refs,inputs_before_after_equal=True,elapsed_seconds=time.monotonic()-started))
        print(json.dumps(proof),flush=True)
    except BaseException as error:
        S.save(out/'first-failure.json',dict(error=repr(error),traceback=traceback.format_exc(),completed=results));raise

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate',type=Path,required=True);parser.add_argument('--verification',type=Path,required=True)
    parser.add_argument('--output',type=Path);parser.add_argument('--validate-inputs-only',action='store_true');parser.add_argument('--worker',action='store_true')
    args=parser.parse_args()
    if args.validate_inputs_only:
        cref,_,vref=validate(args);print(json.dumps(dict(verified_inputs_only=True,candidate=cref,verification=vref)));return
    check(args.output is not None,'--output required')
    if args.worker:worker(args);return
    out=args.output.resolve();check(not out.exists(),'fresh native output')
    out.parent.mkdir(parents=True,exist_ok=True);log=out.with_suffix('.log')
    command=[sys.executable,str(Path(__file__).resolve()),'--candidate',str(args.candidate.resolve()),'--verification',str(args.verification.resolve()),'--output',str(out),'--worker']
    with log.open('xb')as stream:
        child=subprocess.Popen(command,stdout=stream,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW)
        S.save(out.with_suffix('.owned.json'),dict(pid=child.pid,timeout_seconds=90,hidden_HWND_only=True,whole_game=False))
        try:rc=child.wait(timeout=90)
        except BaseException:
            if child.poll()is None:child.kill();child.wait()
            raise
    check(rc==0,'native child failed; inspect '+str(log));print(log)

if __name__=='__main__':main()
