"""Root-only real hidden-HWND661 native recording/component validation.

Production objects are reused unchanged. Only test-only loader delegates and
the inherited nonvolatile-GPR probe are assembled. Never original Java/client
success, alpha/readback proof or a call through fabricated Vulkan handles.
"""
from pathlib import Path
import argparse
import ctypes as C
import importlib.util
import json
import re
import struct
import subprocess
import sys
import threading
import traceback
from uuid import uuid4

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ROOT=next(p for p in (HERE,*HERE.parents) if (p/'native/providers/vulkan_blit_screen.asm.inc').exists())
def module(name,path):
    sp=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m);return m
S=module('record_native_source',(HERE/'vulkan-record-only-source.py') if (HERE/'vulkan-record-only-source.py').exists() else ROOT/'scripts/vulkan-record-only-source.py')
V=module('record_native_tools',ROOT/'scripts/vulkan-render-owner-source.py')
W=module('record_native_window',ROOT/'tests/win32_window_owner_native.py')
R=module('record_native_COFF',ROOT/'scripts/jimage-owner-candidate.py')
P,U,Q=C.c_void_p,C.c_uint32,C.c_uint64
COMMANDS=('vkBeginCommandBuffer','vkEndCommandBuffer','vkQueueSubmit','vkQueuePresentKHR','vkCmdClearColorImage',
          'vkCmdBeginRenderPass','vkCmdEndRenderPass','vkCmdDrawIndexed','vkUpdateDescriptorSets','vkCmdBindDescriptorSets',
          'vkCmdCopyBufferToImage','vkCreateImageView','vkCreateFramebuffer','vkWaitForFences',
          'vkDestroyImageView','vkDestroyFramebuffer','vkCmdPipelineBarrier')
HELPERS={'fixture_brr_configure','fixture_brr_reset','fixture_brr_fault','fixture_brr_probe','fixture_brr_counters',
         'fixture_brr_shape_error','fixture_brr_descriptor_log','fixture_brr_descriptor_count','fixture_brr_fault_calls'}

def check(value,message):
    if not value:raise AssertionError(message)
def addr(x):return x if isinstance(x,int) else (C.cast(x,P).value if x is not None else 0)
def d(p,o=0):return U.from_address(p+o).value
def q(p,o=0):return Q.from_address(p+o).value

def fixture_source():
    """Actual loaders preserve all args; wrappers count then tail-forward driver."""
    old=(ROOT/'tests/fixtures/vulkan_blit_screen.asm').read_text()
    head=old.split('; Test-only loader delegates',1)[0].replace('BLF_','NF_').replace('CF_ZERO','NF_ZERO')
    out=head+'.const\nnf_gipa_name BYTE \'vkGetInstanceProcAddr\',0\nnf_gdpa_name BYTE \'vkGetDeviceProcAddr\',0\n'
    for i,n in enumerate(COMMANDS):out+='nf_name'+str(i)+" BYTE '"+n+"',0\n"
    out+='ALIGN 8\nnf_names QWORD '+','.join('nf_name'+str(i) for i in range(len(COMMANDS)))+'\n'
    out+='nf_handlers QWORD '+','.join('nf_cmd'+str(i) for i in range(len(COMMANDS)))+'\n'
    out+='''.data
nf_GetProcAddress QWORD 0
nf_gipa QWORD 0
nf_gdpa QWORD 0
nf_real QWORD 17 DUP(0)
PUBLIC fixture_brr_counters,fixture_brr_shape_error,fixture_brr_descriptor_log,fixture_brr_descriptor_count,fixture_brr_fault_calls
fixture_brr_counters QWORD 17 DUP(0)
fixture_brr_shape_error QWORD 0
fixture_brr_descriptor_log QWORD 64 DUP(0)
fixture_brr_descriptor_count QWORD 0
fixture_brr_fault_calls QWORD 0
nf_pass QWORD 0
nf_mode DWORD 0
nf_nth DWORD 0
nf_attempt DWORD 0
.code
PUBLIC fixture_brr_configure,fixture_brr_reset,fixture_brr_fault,GetProcAddress
fixture_brr_configure PROC
 mov nf_GetProcAddress,rcx
 ret
fixture_brr_configure ENDP
fixture_brr_reset PROC
 cmp nf_pass,0
 je nf_reset_valid
 inc fixture_brr_shape_error
 ret
nf_reset_valid:
 lea r10,fixture_brr_counters
 mov r11d,17
nf_reset_loop:
 mov QWORD PTR [r10],0
 add r10,8
 dec r11d
 jnz nf_reset_loop
 mov fixture_brr_descriptor_count,0
 mov fixture_brr_fault_calls,0
 mov nf_mode,0
 mov nf_attempt,0
 ret
fixture_brr_reset ENDP
fixture_brr_fault PROC
 mov nf_mode,ecx
 mov nf_nth,edx
 mov nf_attempt,0
 mov fixture_brr_fault_calls,0
 ret
fixture_brr_fault ENDP
'''
    equal=old[old.index('blf_equal PROC PRIVATE'):old.index('blf_equal ENDP')+len('blf_equal ENDP')].replace('blf_','nf_')
    out+=equal+'\n'
    get=old[old.index('GetProcAddress PROC FRAME'):old.index('GetProcAddress ENDP')+len('GetProcAddress ENDP')]
    get=get.replace('blf_real_GetProcAddress','nf_GetProcAddress').replace('blf_real_gipa','nf_gipa').replace('blf_name_gipa','nf_gipa_name').replace('blf_gipa','nf_gipa_hook').replace('blf_equal','nf_equal').replace('blf_getproc','nf_getproc')
    out+=get+'\n'
    out+='''NF_FRAME nf_gipa_hook,32
 mov rbx,rdx
 call QWORD PTR nf_gipa
 mov r12,rax
 test r12,r12
 jz nf_gipa_done
 mov rcx,rbx
 lea rdx,nf_gdpa_name
 call nf_equal
 test eax,eax
 jz nf_gipa_real
 mov nf_gdpa,r12
 lea rax,nf_gdpa_hook
 jmp nf_gipa_done
nf_gipa_real:
 mov rax,r12
nf_gipa_done:
 NF_RETURN nf_gipa_hook,32
NF_FRAME nf_gdpa_hook,32
 mov rbx,rdx
 call QWORD PTR nf_gdpa
 mov r12,rax
 test r12,r12
 jz nf_gdpa_done
 xor esi,esi
nf_gdpa_find:
 mov rcx,rbx
 lea rax,nf_names
 mov rdx,[rax+rsi*8]
 call nf_equal
 test eax,eax
 jnz nf_gdpa_found
 inc esi
 cmp esi,17
 jb nf_gdpa_find
 mov rax,r12
 jmp nf_gdpa_done
nf_gdpa_found:
 lea rax,nf_real
 mov [rax+rsi*8],r12
 lea rax,nf_handlers
 mov rax,[rax+rsi*8]
nf_gdpa_done:
 NF_RETURN nf_gdpa_hook,32
'''
    for i,n in enumerate(COMMANDS):
        out+='nf_cmd'+str(i)+' PROC PRIVATE\n inc QWORD PTR [fixture_brr_counters+'+str(i*8)+']\n'
        if n in ('vkCreateImageView','vkCreateFramebuffer','vkWaitForFences'):
            mode={'vkCreateImageView':1,'vkCreateFramebuffer':2,'vkWaitForFences':3}[n]
            out+=' cmp nf_mode,'+str(mode)+'\n jne nf_forward'+str(i)+'\n inc nf_attempt\n mov eax,nf_attempt\n cmp eax,nf_nth\n jne nf_forward'+str(i)+'\n mov nf_mode,0\n inc fixture_brr_fault_calls\n'
            if mode!=3:out+=' mov rax,06666555544443333h\n mov [r9],rax\n mov eax,-1\n ret\n'
            else:out+=' mov eax,2\n ret\n'
        if n in ('vkDestroyImageView','vkDestroyFramebuffer'):
            out+=' mov rax,06666555544443333h\n cmp rdx,rax\n jne nf_forward'+str(i)+'\n inc fixture_brr_shape_error\n ret\n'
        if n=='vkCmdBeginRenderPass':
            out+=' cmp nf_pass,0\n je nf_pass_begin_ok\n inc fixture_brr_shape_error\nnf_pass_begin_ok:\n mov nf_pass,1\n'
        if n=='vkCmdEndRenderPass':
            out+=' cmp nf_pass,1\n je nf_pass_end_ok\n inc fixture_brr_shape_error\nnf_pass_end_ok:\n mov nf_pass,0\n'
        if n=='vkCmdDrawIndexed':
            out+=''' cmp nf_pass,1
 jne nf_draw_bad
 cmp edx,6
 jne nf_draw_bad
 cmp r8d,1
 jne nf_draw_bad
 cmp r9d,0
 jne nf_draw_bad
 cmp DWORD PTR [rsp+40],0
 jne nf_draw_bad
 cmp DWORD PTR [rsp+48],0
 je nf_draw_ok
nf_draw_bad:
 inc fixture_brr_shape_error
nf_draw_ok:
'''
        if n=='vkCmdBindDescriptorSets':
            out+=''' mov rax,fixture_brr_descriptor_count
 cmp rax,64
 jae nf_descriptor_bad
 cmp DWORD PTR [rsp+40],1
 jne nf_descriptor_bad
 mov r10,[rsp+48]
 mov r10,[r10]
 lea r11,fixture_brr_descriptor_log
 mov [r11+rax*8],r10
 inc fixture_brr_descriptor_count
 jmp nf_descriptor_ok
nf_descriptor_bad:
 inc fixture_brr_shape_error
nf_descriptor_ok:
'''
        if n in ('vkCmdClearColorImage','vkCmdCopyBufferToImage'):
            out+=' cmp nf_pass,0\n je nf_outside'+str(i)+'\n inc fixture_brr_shape_error\nnf_outside'+str(i)+':\n'
        out+='nf_forward'+str(i)+':\n jmp QWORD PTR [nf_real+'+str(i*8)+']\nnf_cmd'+str(i)+' ENDP\n'
    probe=(ROOT/'tests/fixtures/vulkan_record_guard.asm').read_text()
    probe=probe[probe.index('PUBLIC fixture_vrg_probe'):probe.index('fixture_vrg_probe ENDP')+len('fixture_vrg_probe ENDP')]
    out+=probe.replace('fixture_vrg_probe','fixture_brr_probe').replace('vg_probe_','nf_probe_')+'\nEND\n'
    return out

def inputs(candidate,verification):
    c=json.loads(Path(candidate).read_text());v=json.loads(Path(verification).read_text())
    check(v['verified'] and v['complete_COFF_equal'] and v['complete_PE_byte_equal'] and v['inputs_before_after_equal'] and v['candidate']==S.artifact(candidate),'exact production whole COFF/PE authority')
    check(c['record_only_abi']==S.ABI and c['old_blit_object_linked'] is False and c['unique_combined_guard_lower'],'new complete provider plus unique frozen guard lower')
    for r in c['inputs']:S.checked(r)
    for u in c['units']+c['lower_units']:
        for k in ('assembly','object','canonical_assembly','canonical_object'):S.checked(u[k])
    return c

def build_fixture(output,c,relink=None):
    output.mkdir();text=fixture_source();units=[];facts=[];images=[]
    previous=json.loads(Path(relink).read_text()) if relink else None
    if previous:
        check(previous['verified'] and previous['whole_fixture_COFF_equal'] and previous['whole_fixture_PE_equal'],'previous exact helper pair authority')
        for k in ('actual_unit','canonical_unit'):
            for r in previous[k].values():S.checked(r)
            check(S.checked(previous[k]['assembly']).read_text()==text,'relinked fixture source exactly unchanged')
    exports=S.EXPORTS|HELPERS|{n for u in c['lower_units'] for n in u['exports']}
    for mode in ('actual','canonical'):
        d=output/mode;d.mkdir();a=d/'fixture.asm';o=d/'fixture.obj';im=d/'vulkan-record-only-native.dll'
        if previous:
            prior=previous['actual_unit' if mode=='actual' else 'canonical_unit'];a=Path(prior['assembly']['path']);o=Path(prior['object']['path'])
            S.save(d/'helper-reuse.json',dict(previous_fixture=S.artifact(relink),unit=prior,ML64_invocations=0,whole_source_equal=True))
        else:
            S.save(a,text);V.execute([V.TOOLS/'ml64.exe','/nologo','/c','/Fo'+str(o),a],d/'assembler.log')
        facts.append(R.normalized_coff(o));key='object' if mode=='actual' else 'canonical_object'
        command=[V.TOOLS/'link.exe','/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/INCREMENTAL:NO','/DYNAMICBASE','/NXCOMPAT','/BREPRO',
                 '/OUT:'+str(im),o,*[u[key]['path'] for u in c['units']+c['lower_units']],*[V.SDK/(n+'.lib') for n in ('kernel32','user32')],*['/EXPORT:'+n for n in sorted(exports)]]
        S.save(d/'link-command.json',[str(x) for x in command]);V.execute(command,d/'linker.log')
        units.append(dict(assembly=S.artifact(a),object=S.artifact(o)));images.append(S.artifact(im))
    check(facts[0]==facts[1] and S.checked(images[0]).read_bytes()==S.checked(images[1]).read_bytes(),'complete test-only fixture COFF/PE equality')
    return S.save(output/'verification.json',dict(verified=True,whole_fixture_COFF_equal=True,whole_fixture_PE_equal=True,
        actual_unit=units[0],canonical_unit=units[1],actual_image=images[0],canonical_image=images[1],production_units=c['units']+c['lower_units'],
        production_instructions_patched=False,all_successful_GPU_calls_forwarded_to_real_driver=True,
        helper_relinked_from=S.artifact(relink) if relink else None,ML64_invocations=0 if relink else 2,LINK_invocations=2))

class Buffer:
    def __init__(self,n,fill=0):
        self.n=n;self.b=(Q*((n+7)//8+2))();self.b[0]=0x123456789ABCDEF0;self.b[-1]=0xFEDCBA9876543210;self.p=C.addressof(self.b)+8;C.memset(self.p,fill,n)
    def raw(self):return C.string_at(self.p,self.n)
    def guards(self):check((self.b[0],self.b[-1])==(0x123456789ABCDEF0,0xFEDCBA9876543210),'all native packet/owner span guards')

class API:
    def __init__(self,image):
        self.dll=C.WinDLL(str(image));self.count=0;self.lock=threading.Lock()
        self.probe=getattr(self.dll,'fixture_brr_probe');self.probe.argtypes=[P,P,P];self.probe.restype=U
        self.reset=getattr(self.dll,'fixture_brr_reset');self.reset.argtypes=[];self.reset.restype=None
        self.fault=getattr(self.dll,'fixture_brr_fault');self.fault.argtypes=[U,U];self.fault.restype=None
        configure=getattr(self.dll,'fixture_brr_configure');configure.argtypes=[P];configure.restype=None
        system=C.WinDLL('kernel32.dll');configure(C.cast(system.GetProcAddress,P).value)
        self.pool=C.addressof((C.c_ubyte*128).in_dll(self.dll,S.POOL))
    def invoke(self,n,*args):
        argv=(Q*4)(*[addr(x) for x in args],*[0]*(4-len(args)));result=(Q*2)();target=C.cast(getattr(self.dll,n),P).value
        with self.lock:self.count+=1
        actual=self.probe(target,argv,result);check(d(C.addressof(result),4)==0,'all8 nonvolatile Win64 GPRs through production call')
        check(actual==d(C.addressof(result)),'consistent native status');return actual
    def bc(self,n,*a):return self.invoke('boom_vulkan_frame_base_'+n,*a)
    def low(self,n,*a):return self.invoke('boom_vulkan_frame_owner_'+n,*a)
    def co(self,n,*a):return self.invoke('boom_vulkan_record_coordinator_'+n,*a)
    def rr(self,n,*a):return self.invoke('boom_vulkan_blit_record_'+n,*a)
    def counters(self):
        raw=(Q*len(COMMANDS)).in_dll(self.dll,'fixture_brr_counters');check(Q.in_dll(self.dll,'fixture_brr_shape_error').value==0,'no bad draw/pass/poison driver forwarding')
        return dict(zip(COMMANDS,map(int,raw)))
    def descriptors(self):
        n=Q.in_dll(self.dll,'fixture_brr_descriptor_count').value;return list((Q*64).in_dll(self.dll,'fixture_brr_descriptor_log'))[:n]

TEXTURES=(bytes([11,79,157,7,211,23,69,31,37,181,13,47,251,107,227,63]),
          bytes([201,17,99,101,43,211,79,111,139,59,237,121,83,167,31,131]))

class Session:
    def __init__(self,api):
        self.api=api;self.base=Buffer(4096);self.side=Buffer(2048);self.coordinator=Buffer(16384);self.owners=[Buffer(16384),Buffer(16384)]
        self.name=C.create_unicode_buffer('Boom_RecordOnly_'+uuid4().hex);self.title=C.create_unicode_buffer('Owned hidden canonical record validation')
        self.window=W.Config(0x46435757,1,64,0,C.addressof(self.name),len(self.name.value),96,C.addressof(self.title),len(self.title.value),96,0,0)
        self.config=Buffer(64);C.memmove(self.config.p,struct.pack('<4IQ10I',0x46434B56,1,64,0,C.addressof(self.window),0x402000,2,2,1,6,0,0,0,0,0),64)
        check(api.bc('init',self.base.p)==0 and api.bc('open',self.base.p,self.config.p)==0,'real hardware Vulkan2 hidden HWND base')
        check(api.low('init',self.side.p,self.base.p)==0 and api.low('attach',self.side.p)==0,'real guarded ABI2 attachment')
        check(api.co('init',self.coordinator.p,self.side.p,self.base.p)==0 and api.co('open',self.coordinator.p)==0,'canonical coordinator live resource child')
        self.textures=[];self.sources=[]
        for owner,raw in zip(self.owners,TEXTURES):
            t=Buffer(len(raw));C.memmove(t.p,raw,len(raw));self.textures.append(t)
            cfg=Buffer(64);C.memmove(cfg.p,struct.pack('<8IQQIIQ',0x31434242,1,64,0,2,2,4,4,t.p,len(raw),0x7F,1,0),64);self.sources.append(cfg)
            check(api.rr('init',owner.p,self.coordinator.p,api.pool)==0 and api.rr('open',owner.p,cfg.p)==0,'two independently created immutable original blit sources')
    def frame(self):
        f=Buffer(128,0xA5);check(self.api.co('begin',self.coordinator.p,f.p,128)==0,'one coordinator canonical frame begin');return f
    def seed(self,rgba=0x7B47535B):check(self.api.co('seed_rgba',self.coordinator.p,rgba)==0,'distinct explicit full-RGBA source command seed')
    def prepare(self,index,frame):
        r=Buffer(128,0xA5);check(self.api.rr('prepare',self.owners[index].p,frame.p,r.p,128)==0,'real canonical issuer request');return r
    def draw(self,index,frame,request,expected=0):
        o=Buffer(96,0xA5);before=o.raw();result=self.api.rr('draw',self.owners[index].p,frame.p,request.p,o.p)
        check(result==expected,'record-only draw status '+str(result)+' expected '+str(expected));o.guards()
        if expected:check(o.raw()==before,'failed draw output unchanged')
        else:check(struct.unpack_from('<4I',o.raw())==(0x31525242,1,96,1) and d(o.p,88)==1 and d(o.p,92)==0,'commands only receipt; no submit/present/pixels claim')
        return o
    def lower(self):
        s=Buffer(128);check(self.api.low('status',self.side.p,s.p,128)==0,'read-only real lower status');return s
    def collect(self):
        for o in self.owners:check(self.api.rr('collect',o.p)==0,'exact settled references collect')
    def close(self):
        self.collect()
        for o in self.owners:check(self.api.rr('close',o.p)==0,'descriptor/source/child cleanup after refs')
        check(self.api.co('close',self.coordinator.p)==0 and self.api.low('close',self.side.p)==0 and self.api.bc('close',self.base.p)==0,'all coordinator children/window/device closed')
        for b in [self.base,self.side,self.coordinator,*self.owners,*self.textures,*self.sources]:b.guards()

def native(api,scope):
    cases=[]
    def add(n):cases.append(n)
    s=Session(api);api.reset();before=s.lower();f=s.frame();c=api.counters();check(c['vkBeginCommandBuffer']==1,'exact one command buffer begin')
    # No LOAD ticket can be issued until the actual coordinator seed happened.
    failed=Buffer(128,0xA5);old=failed.raw();check(api.rr('prepare',s.owners[0].p,f.p,failed.p,128)==5023 and failed.raw()==old,'unseeded LOAD fails with no publication')
    s.seed();afterseed=api.counters();check(afterseed['vkCmdClearColorImage']==1,'one separately requested seed clear')
    reqs=[s.prepare(i,f) for i in (0,1)];descriptors=[q(o.p+4096,168) for o in s.owners];check(descriptors[0]!=descriptors[1],'separate immutable descriptor sets')
    a=s.draw(0,f,reqs[0]);check(api.rr('collect',s.owners[0].p)==170 and api.rr('close',s.owners[0].p)==170,'references cannot be freed during recording')
    b=s.draw(1,f,reqs[1]);afterdraw=api.counters()
    check(api.descriptors()==descriptors,'actual descriptor bind order A then B')
    check([q(o.p+4096,168) for o in s.owners]==descriptors,'recording B did not replace A descriptor')
    check(afterdraw['vkCmdClearColorImage']==1 and afterdraw['vkBeginCommandBuffer']==1 and afterdraw['vkEndCommandBuffer']==0 and afterdraw['vkQueueSubmit']==0 and afterdraw['vkQueuePresentKHR']==0,'two draws add no clear/frame-CB end/submit/present')
    check(afterdraw['vkUpdateDescriptorSets']==0 and afterdraw['vkCmdDrawIndexed']==2 and afterdraw['vkCmdBeginRenderPass']==2 and afterdraw['vkCmdEndRenderPass']==2,'immutable descriptors/two balanced LOAD passes/two original draws')
    check(afterdraw['vkCmdCopyBufferToImage']==2,'two independent source uploads')
    s.draw(0,f,reqs[0],13)
    check(api.co('finish',s.coordinator.p)==0,'coordinator one synchronous end/present')
    done=api.counters();after=s.lower();check(done['vkEndCommandBuffer']==1 and done['vkQueueSubmit']==1 and done['vkQueuePresentKHR']==1,'one actual coordinator CB end/submit/present')
    check(q(after.p,88)==q(before.p,88)+1,'real lower present-resource completion counter')
    for o in s.owners:
        g=q(o.p,80);check(d(g,88)==1 and d(g,92)==0,'source upload committed only after exact end and no live pins')
    s.collect();add('two-real-immutable-source-owners-one-canonical-frame-ordered-LOAD-draws-and-present')
    # Committed sources sample again without descriptor rewrite or image upload.
    api.reset();f=s.frame();s.seed(0x4D112233);r=s.prepare(0,f);s.draw(0,f,r);check(api.counters()['vkCmdCopyBufferToImage']==0,'settled source layout reuses immutable texture')
    check(api.co('finish',s.coordinator.p)==0,'second exact end');s.collect();add('committed-source-reuse-without-descriptor-or-upload-mutation')
    # All external packet corruptions must reject before any command.
    api.reset();f=s.frame();s.seed();r=s.prepare(0,f);baseline=api.counters()
    for off in range(0,128,4):
        bad=Buffer(128);C.memmove(bad.p,r.p,128);U.from_address(bad.p+off).value^=1;s.draw(0,f,bad,13)
    for off in range(0,128,4):
        bad=Buffer(128);C.memmove(bad.p,f.p,128);U.from_address(bad.p+off).value^=1;s.draw(0,bad,r,13)
    check(api.counters()==baseline,'all packet failures issued zero commands/resources')
    check(api.co('abort',s.coordinator.p)==0,'abort no-draw frame');s.collect();add('all64-native-packet-DWORD-corruptions-zero-command-publication')
    # Ordinary failed create outputs are intentionally local poison; no destroy
    # wrapper forwards that invalid value to the real driver.
    for mode in (1,2):
        api.reset();f=s.frame();s.seed();r=s.prepare(0,f);api.fault(mode,1);baseline=api.counters();s.draw(0,f,r,31);after=api.counters()
        check(after['vkCmdDrawIndexed']==baseline['vkCmdDrawIndexed'] and after['vkCmdClearColorImage']==1,'failed target create before any draw/hidden clear')
        check(Q.in_dll(api.dll,'fixture_brr_fault_calls').value==1,'one actual controlled local-output failure')
        check(d(s.coordinator.p,128)==1 and d(s.coordinator.p,136)==0,'coordinator guard/pass capability retained after pre-command failure')
        check(api.co('abort',s.coordinator.p)==0,'abort failed-prepare frame');s.collect()
    add('real-frame-view-and-framebuffer-local-output-poison-rollback')
    for nth in (1,2):
        api.reset();f=s.frame();s.seed();r=s.prepare(0,f);s.draw(0,f,r);api.fault(3,nth)
        check(api.co('finish',s.coordinator.p)==1460,'submit/present wait timeout propagates')
        g=q(s.owners[0].p,80);check(d(g,92)==1 and api.rr('collect',s.owners[0].p)==170,'timeout keeps exact referenced source/pipeline/target pins')
        timeout_counts=api.counters();check(api.co('finish',s.coordinator.p)==0,'coordinator explicit same-frame end retry')
        settled=api.counters();check(settled['vkCmdDrawIndexed']==timeout_counts['vkCmdDrawIndexed'] and settled['vkEndCommandBuffer']==1 and settled['vkQueueSubmit']==1 and settled['vkQueuePresentKHR']==1,'retry never re-records/re-ends/re-submits/re-presents')
        s.collect()
    add('real-submit-and-present-fence-timeouts-retain-refs-and-resume-once')
    if scope=='all':
        # Deliberate corruption of THIS coordinator's saved packet only. No
        # private lower lease, dispatch pointer or production instruction is
        # changed. Restore the exact packet from the same still-live lease.
        api.reset();f=s.frame();s.seed();r=s.prepare(0,f);s.draw(0,f,r);p=s.coordinator.p+2176;exact=C.string_at(p,192)
        C.c_ubyte.from_address(p+56).value^=1;bad=C.string_at(p,192);counts=api.counters()
        check(api.co('finish',s.coordinator.p)==13 and C.string_at(p,192)==bad and d(s.coordinator.p,128)==1 and d(s.coordinator.p,132)==1,'bad retained packet release keeps real lower lease')
        check(api.rr('retry_release',s.owners[0].p)==13 and C.string_at(p,192)==bad,'same bad persistent packet retry is not success')
        C.memmove(p,exact,192);check(api.rr('retry_release',s.owners[0].p)==0,'restored exact same lease explicitly releases')
        check(api.counters()==counts,'all release attempts perform no GPU command')
        check(api.co('finish',s.coordinator.p)==0,'explicit end only after release recovered');s.collect();add('owned-saved-packet-corruption-retention-and-exact-explicit-retry-with-no-GPU-commands')
    # B=A+12288 overlaps only A's reserved tail, so A's ticket array is clean.
    # Both inits happen before either registration; open A succeeds. B's open
    # must hit the NEW complete-owner span check, with no resource API side effect.
    big=Buffer(32768);ap=big.p;bp=big.p+12288
    check(api.rr('init',ap,s.coordinator.p,api.pool)==0 and api.rr('init',bp,s.coordinator.p,api.pool)==0,'two pre-registration partially overlapping owner inits')
    check(api.rr('open',ap,s.sources[0].p)==0,'first owner opens before conflicting second registration')
    a_prefix=C.string_at(ap,8192);a_registry=q(ap,80);a_record=C.string_at(a_registry,128)
    b_generation=q(bp,152);b_child=q(bp+4096,72);api.reset();baseline=api.counters()
    check(api.rr('open',bp,s.sources[1].p)==87,'new open-time complete owner overlap seam rejects second owner')
    check(api.counters()==baseline and q(bp+4096,72)==b_child==0 and q(bp,152)==b_generation and q(bp,80)==0 and d(bp,12)==1,'rejected B acquired no resource child, registry, generation or GPU side effect')
    check(C.string_at(ap,8192)==a_prefix and C.string_at(a_registry,128)==a_record,'A live control/resource prefix and canonical registry unchanged')
    check(api.rr('close',bp)==0 and api.rr('close',ap)==0,'both overlapping initialized owners close safely without fake handles')
    big.guards()
    # B=A+8192 writes into A's unused ticket array. A open must fail BEFORE any
    # resource, and malformed ticket bytes must never be destroyed as handles.
    polluted=Buffer(32768);ap=polluted.p;bp=ap+8192
    check(api.rr('init',ap,s.coordinator.p,api.pool)==0 and api.rr('init',bp,s.coordinator.p,api.pool)==0,'ticket-region overlapping pre-registration inits')
    api.reset();baseline=api.counters();check(api.rr('open',ap,s.sources[0].p)==13 and api.counters()==baseline and q(ap+4096,72)==0,'polluted unissued ticket storage rejects before resource calls')
    check(api.rr('collect',ap)==13 and api.counters()==baseline,'unknown ticket state cannot destroy B self as framebuffer')
    check(api.rr('close',bp)==0,'unopened overlapping B closes without resources')
    # A is deliberately retained as malformed metadata; it owns no child/GPU
    # resources and is not cleared to manufacture a successful close.
    check(q(ap+4096,72)==0 and q(ap,80)==0,'rejected polluted A has no native/GPU lifetime obligations')
    polluted.guards()
    add('post-init-partial-overlap-open-seam-and-unissued-ticket-pollution-fail-closed')
    s.close()
    # Fresh source's unsubmitted upload must be poisoned on abort, then close
    # and reopen allocate a new source generation instead of guessing a layout.
    s=Session(api);api.reset();f=s.frame();s.seed();r=s.prepare(0,f);s.draw(0,f,r);g=q(s.owners[0].p,80)
    check(d(g,88)==2 and api.co('abort',s.coordinator.p)==0 and d(g,88)==3,'abort poisons pending source content/layout')
    s.collect();f=s.frame();s.seed();out=Buffer(128,0xA5);before=out.raw();check(api.rr('prepare',s.owners[0].p,f.p,out.p,128)==5023 and out.raw()==before,'poisoned generation cannot issue LOAD draw')
    check(api.co('abort',s.coordinator.p)==0,'close poison refusal frame');s.close();add('first-upload-abort-poisons-unexecuted-generation-until-close')
    return cases

def worker(a):
    c=inputs(a.candidate,a.verification);f=json.loads(a.reuse_fixture.read_text());check(f['verified'] and f['production_units']==c['units']+c['lower_units'],'exact reused test fixture/production object identities')
    api=API(S.checked(f['actual_image']));cases=native(api,a.scope)
    return S.save(a.output/'verification.json',dict(verified=True,production_candidate=S.artifact(a.candidate),production_verification=S.artifact(a.verification),
        fixture=S.artifact(a.reuse_fixture),native_runner=S.artifact(__file__),cases=cases,case_count=len(cases),production_requests=api.count,
        actual_machine_and_GPU_execution=True,real_own_hidden_HWND=True,production_instructions_patched=False,
        swapchain_readback=False,alpha_or_RGB_pixel_readback=False,submitted_present_resource_completion=True,
        original_Java_adapter=False,original_GUI_equivalence=False,full_game_ready=False))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--candidate',type=Path);p.add_argument('--verification',type=Path);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--scope',choices=('normal','all'),default='normal');p.add_argument('--reuse-fixture',type=Path);p.add_argument('--relink-fixture',type=Path)
    p.add_argument('--prepare-only',action='store_true');p.add_argument('--validate-inputs-only',action='store_true');p.add_argument('--worker',action='store_true');a=p.parse_args()
    a.output=a.output.resolve();check(a.output.is_relative_to(ROOT/'.boom') and (a.worker or not a.output.exists()),'fresh ignored native/plan output')
    if a.prepare_only:
        a.output.mkdir(parents=True);asm=S.save(a.output/'fixture.asm',fixture_source());print(json.dumps(S.save(a.output/'native-plan.json',dict(source_only=True,fixture=asm,runner=S.artifact(__file__),machine_or_GPU_executed=False))));return
    check(a.candidate and a.verification,'explicit machine candidate/proof required');c=inputs(a.candidate,a.verification)
    if a.validate_inputs_only:print(json.dumps(dict(verified=True,scope='inputs only, no ML/LINK/native/GPU')));return
    if a.worker:print(json.dumps(worker(a)));return
    a.output.mkdir(parents=True)
    before=[S.artifact(p) for p in (__file__,S.__file__,V.__file__,W.__file__,R.__file__,a.candidate,a.verification,ROOT/'tests/fixtures/vulkan_blit_screen.asm',ROOT/'tests/fixtures/vulkan_record_guard.asm')]+c['inputs']
    check(not (a.reuse_fixture and a.relink_fixture),'choose existing exact DLL or relink unchanged helper objects')
    if a.relink_fixture:
        before.append(S.artifact(a.relink_fixture));prior=json.loads(a.relink_fixture.read_text())
        before += [r for k in ('actual_unit','canonical_unit') for r in prior[k].values()]
    for u in c['units']+c['lower_units']:
        before += [u[k] for k in ('assembly','object','canonical_assembly','canonical_object')]
    try:
        f=S.artifact(a.reuse_fixture) if a.reuse_fixture else build_fixture(a.output/'fixture',c,a.relink_fixture)
        command=[sys.executable,'-B','-I',__file__,'--worker','--candidate',str(a.candidate),'--verification',str(a.verification),'--output',str(a.output),
                 '--reuse-fixture',f['path'],'--scope',a.scope]
        result=subprocess.run(command,cwd=ROOT,capture_output=True,timeout=90,creationflags=subprocess.CREATE_NO_WINDOW)
        (a.output/'worker-stdout.txt').write_bytes(result.stdout);(a.output/'worker-stderr.txt').write_bytes(result.stderr)
        check(result.returncode==0,'owned native worker failed; preserve stdout/stderr and all state evidence')
        for ref in before:S.checked(ref)
        S.checked(f)
        S.save(a.output/'inputs-before-after.json',dict(verified=True,inputs=before,inputs_before_after_equal=True,native=S.artifact(a.output/'verification.json'),fixture=f,worker_isolated=True,worker_window_hidden=True))
        print(json.dumps(S.artifact(a.output/'verification.json')))
    except BaseException as e:
        S.save(a.output/'first-failure.json',dict(error=repr(e),traceback=traceback.format_exc(),production_candidate=S.artifact(a.candidate)))
        raise

if __name__=='__main__':main()
