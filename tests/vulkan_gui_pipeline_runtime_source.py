"""Pure finite Source/layout/reference tests;no Vulkan/native execution."""
from pathlib import Path
import argparse
import ast
import importlib.util
import json
import re
import struct
import sys

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
PACKAGE=HERE.parent
sp=importlib.util.spec_from_file_location('gui691_Source_tests',PACKAGE/'scripts/vulkan-gui-pipeline-runtime-source.py');S=importlib.util.module_from_spec(sp);sp.loader.exec_module(S)


def main(args):
    pref=S.artifact(args.source_verification);p=S.read(pref);asm=S.checked(p['assembly']).read_text()
    S.need(p['verified']and p['abi']==S.ABI and asm==S.checked(p['canonical_assembly']).read_text(),'Complete Source/canonical bytes')
    _,_,inverse=S.project(S.OLD.read_text())
    S.need(json.loads(json.dumps(inverse))==S.read(p['helper_Source_inverse']),'All selected old helper/depth clone inverses')
    checks=S.audit(asm);groups=[dict(name='whole-TU-public-closure-and-helper-inverse',passed=True,checks=checks)]
    kernel,pipeline,life,close=S.component_sources(S.TEMPLATE.read_text())
    # Independent typed layout arithmetic for key new fixed-function blocks.
    color_attachment=[1,6,7,0,1,7,0,15]
    depth_fields=[0,1,1,3,0,0]
    S.need(struct.calcsize('<8I')==32 and 'gp_color_attachment DWORD '+','.join(map(str,color_attachment))in asm,'Full distinct RGB/alpha blend/mask record')
    S.need(' DWORD '+','.join(map(str,depth_fields))in asm and 'gp_vertex_attrs DWORD 0,0,106,0,1,0,37,12'in asm,'Enabled LEQUAL/depthwrite and actual PC16 formats')
    S.need(all(x in pipeline for x in('mov DWORD PTR [rsp+84],2','mov DWORD PTR [rsp+168],126',
        'mov DWORD PTR [rsp+192],3','mov DWORD PTR [rsp+264],1','mov [rsp+288],rax')),'Actual two LOAD attachments/depth reference')
    S.need('mov DWORD PTR [rsp+132],6'in pipeline and 'mov DWORD PTR [rsp+140],011h'in pipeline and
        'mov DWORD PTR [rsp+88],3'in pipeline and 'mov QWORD PTR [rdx+16],144'in pipeline,'Actual three immutable UBO sets,uniform6,range144')
    groups.append(dict(name='typed-fixed-function-and-three-descriptor-layouts',passed=True))
    S.need(kernel.index('call boom_ui_uniform_upload_view_acquire_v1')<kernel.index('call gp_create_graphics')and
        'boom_ui_uniform_upload_view_acquire_v1'not in life and 'BF_UpdateDescriptorSets'not in life,'No view acquisition or descriptor mutation in an active frame')
    S.need(life.index('call boom_vulkan_frame_record_acquire')<life.index('call gp_record')<life.index('call boom_vulkan_frame_record_release')<life.index('call boom_vulkan_frame_owner_end'),
        'Actual canonical guard spans recording;exact end after release')
    S.need(close.index('call gp_idle')<close.index('GP_DESTROY 280')<close.index('call boom_ui_uniform_upload_view_release_v1')<close.index('call boom_vulkan_frame_owner_child_release'),
        'Same-epoch settled,resource destruction,view returns,child release last')
    S.need('mov DWORD PTR [rbx+312],1'in life and life.index('call boom_vulkan_frame_owner_end')<life.index('mov DWORD PTR [rbx+312],1'),
        'Pixel publication requires exact successful end')
    groups.append(dict(name='lease-guard-record-retry-completion-and-close-order',passed=True))
    S.need('mov r8d,0C180h'in kernel and 'mov r8d,08200h'in kernel and 'mov DWORD PTR [rsp+76],022h'in kernel,
        'Actual format requirements include color blend and D32 depth+transfer destination')
    S.need('mov DWORD PTR [rsp+132],0600h'in life and 'mov QWORD PTR [rsp+48],4'in life and
        'mov DWORD PTR [rsp+116],02000h'in life,'Depth attachment and buffer host visibility dependencies')
    intervals=[(0,512),(512,880),(1024,1792),(1792,1920),(1920,2048),(2048,2240),(2240,2624),(4096,4224)]
    S.need(all(0<=a<b<=8192 for a,b in intervals)and all(b<=c or d<=a for i,(a,b)in enumerate(intervals)for c,d in intervals[i+1:]),'No new-owner internal overlap')
    groups.append(dict(name='image-feature-barrier-and-private-owner-regions',passed=True))
    negatives=[('blit-RGB7',asm.replace('gp_color_attachment DWORD 1,6,7,0,1,7,0,15','gp_color_attachment DWORD 1,6,7,0,1,7,0,7')),
        ('depth-off',asm.replace('gp_depth_stencil DWORD 25,0\n QWORD 0\n DWORD 0,1,1,3,0,0','gp_depth_stencil DWORD 25,0\n QWORD 0\n DWORD 0,0,0,0,0,0')),
        ('missing-D32-support',asm.replace('mov r8d,08200h','mov r8d,08000h')),
        ('private-lower-import',asm.replace('EXTERN GetCurrentThreadId:PROC','EXTERN GetCurrentThreadId:PROC\nEXTERN vf_enter:PROC')),
        ('bad-branch',asm.replace('jz gp_header_done','jz absent_gui691',1)),
        ('illegal-address-scale',asm.replace('mov r14,rsi','mov r14,[rsi*16]',1))]
    rejected=[]
    for name,bad in negatives:
        try:S.audit(bad)
        except(ValueError,KeyError):rejected.append(name)
        else:raise AssertionError('Accepted Source mutation '+name)
    groups.append(dict(name='concrete-Source-mutation-refusals',passed=True,rejected=rejected))
    # Import only reference/data definitions. Api/WinDLL is never instantiated.
    nspec=importlib.util.spec_from_file_location('gui691_pure_reference',HERE/'vulkan_gui_pipeline_runtime_native.py');N=importlib.util.module_from_spec(nspec);nspec.loader.exec_module(N)
    scene=[]
    for z,mod in((.6,[1,.5,.75,.75]),(.8,[.2,1,.2,1]),(.4,[.25,1,.5,.5])):
        matrix=[0.0]*16;matrix[14]=struct.unpack('<f',struct.pack('<f',z))[0]
        scene.append(dict(ModelView=matrix,ColorModulator=mod))
    expected,reference=N.reference(scene,4,4,[20,40,80,96])
    S.need(len(expected)==64 and expected[:4]!=expected[-4:]and reference['left_and_top_RGBA'][3]!=96,
        'Finite color/alpha/depth reference has distinguishable clear/background/foreground')
    S.need(reference['draw_depths'][0]<reference['draw_depths'][1]and reference['draw_depths'][2]<reference['draw_depths'][0],
        'Behind rejection and front blend are independently distinguished')
    for path in(HERE/'vulkan_gui_pipeline_runtime_native.py',PACKAGE/'scripts/vulkan-gui-pipeline-runtime-build.py'):ast.parse(path.read_text())
    groups.append(dict(name='finite-pixel-reference-and-explicit-Root-boundaries',passed=True,reference=reference))
    operand_cases=[]
    for operand in('[rsp+rdi*4+64]','[rsp+168]','[rsp+172]'):
        typed='movss DWORD PTR '+operand+',xmm0'
        untyped='movss '+operand+',xmm0'
        S.need(asm.count(typed)==1,'Exact intended32-bit scalar store')
        try:S.audit(asm.replace(typed,untyped))
        except ValueError:operand_cases.append(operand)
        else:raise AssertionError('Untyped MOVSS accepted')
    groups.append(dict(name='three-actual-MASM-failure-operands-fixed-and-refused-if-reintroduced',passed=True,
        rejected=operand_cases,scalar_store_bits=32,register_or_arithmetic_changed=False))
    # Distinguishable same-child/new-token and unpublished-begin authority probes.
    def authority(epoch,phase,known,current_child,current_frame,child,guard=False,lost=False):
        if not epoch:return 'refuse'
        if current_child==current_frame==0:
            return 'retire-only'if not guard and(phase==0 or(phase==10 and lost))else'refuse'
        if not known or current_child!=child or current_frame!=known:return 'refuse'
        return 'owned-abort'
    probes=[(True,3,101,7,102,7,False,False,'refuse'),
        (True,3,101,7,101,7,False,False,'owned-abort'),
        (True,1,0,7,102,7,False,False,'refuse'),
        (True,1,101,7,101,7,False,False,'owned-abort'),
        (True,0,101,0,0,7,False,False,'retire-only'),
        (True,10,101,0,0,7,False,True,'retire-only'),
        (True,0,101,0,0,7,True,False,'refuse'),
        (False,0,101,0,0,7,False,False,'refuse')]
    for *params,want in probes:S.need(authority(*params)==want,'Finite independent ownership witness')
    for before,after in(('cmp rdx,[rbx+328]','cmp rdx,rdx'),
        ('cmp QWORD PTR [rbx+328],0\n je gp_abort_data','cmp QWORD PTR [rbx+328],0\n je gp_abort_lower')):
        try:S.audit(asm.replace(before,after))
        except ValueError:pass
        else:raise AssertionError('Stale abort mutation accepted')
    hookspec=importlib.util.spec_from_file_location('gui691_test_hook',HERE/'vulkan_gui_pipeline_runtime_yield_build.py')
    H=importlib.util.module_from_spec(hookspec);hookspec.loader.exec_module(H)
    variant,hookinverse=H.variant(asm.encode());restored=variant
    for e in reversed(hookinverse['edits']):
        at=e['offset'];b=e['after'].encode();a=e['before'].encode();restored=restored[:at]+a+restored[at+len(b):]
    S.need(restored==asm.encode(),'Complete separate pending-end fixture Source inverse')
    groups.append(dict(name='stale-frame-unpublished-begin-and-local-idle-retirement-authority',passed=True,
        finite_probes=len(probes),Source_refusals=2,hook_complete_Source_inverse=True,actual_GPU_timeout=False))
    # Interpret only the real final scalar return path,with poisoned handles.
    # This is finite Source protocol evidence,not machine/GPU execution.
    def framebuffer_tail(text):
        at=text.index(' call QWORD PTR [rbx+BF_CreateFramebuffer]\n')
        end=text.index(' GP_RETURN gp_create_graphics,512',at)
        return text[at:end+len(' GP_RETURN gp_create_graphics,512')].splitlines()[1:]
    def tail_result(lines,vk_result,handle):
        rax=vk_result&0xffffffff;zf=False;published=None;pc=0
        labels={line[:-1]:i for i,line in enumerate(lines)if line.endswith(':')}
        while pc<len(lines):
            op=lines[pc].strip();pc+=1
            if op=='test eax,eax':zf=(rax&0xffffffff)==0
            elif op=='jnz gp_graphics_done':
                if not zf:pc=labels['gp_graphics_done']
            elif op=='mov rax,[rsp+48]':rax=handle
            elif op=='mov [rbx+280],rax':published=rax
            elif op=='xor eax,eax':rax=0
            elif op=='gp_graphics_done:':pass
            elif op=='GP_RETURN gp_create_graphics,512':return dict(eax=rax&0xffffffff,published=published)
            else:raise ValueError('Unknown return-tail instruction '+op)
        raise ValueError('Missing return-tail return')
    tail=framebuffer_tail(asm);success_cases=[];failure_cases=[]
    for handle in(0x1122334455667788,0x123400000000,0x88776655ffffffff,411344):
        result=tail_result(tail,0,handle)
        S.need(result==dict(eax=0,published=handle),'VkSuccess publishes full handle and returns zero')
        success_cases.append(dict(handle=handle,result=result))
    for vk_result in(-1,-2,-4,7):
        result=tail_result(tail,vk_result,0xdeadbeefcafebabe)
        S.need(result==dict(eax=vk_result&0xffffffff,published=None),'Error skips publication/zero clear and preserves VkResult bits')
        failure_cases.append(dict(VkResult=vk_result,result=result))
    old_tail=[line for line in tail if line.strip()!='xor eax,eax']
    S.need(tail_result(old_tail,0,411344)['eax']==411344,'Controlled missing-clear Source reproduces distinguishable leaked handle return')
    return_mutations=[asm.replace(' mov [rbx+280],rax\n xor eax,eax\ngp_graphics_done:',
        ' mov [rbx+280],rax\ngp_graphics_done:'),
        asm.replace(' xor eax,eax\ngp_graphics_done:\n GP_RETURN gp_create_graphics,512',
        'gp_graphics_done:\n xor eax,eax\n GP_RETURN gp_create_graphics,512')]
    for bad in return_mutations:
        try:S.audit(bad)
        except ValueError:pass
        else:raise AssertionError('Framebuffer success/error protocol mutation accepted')
    groups.append(dict(name='framebuffer-handle-publication-and-status-return-protocol',passed=True,
        successful_full_handle_cases=success_cases,error_preservation_cases=failure_cases,
        prior_Source_counterexample_reproduced=True,rejected_mutations=2,ASM_or_GPU_executed=False))
    refs=[pref,*p['inputs'],p['assembly'],p['canonical_assembly'],p['helper_Source_inverse'],
        *[S.artifact(x)for x in(__file__,HERE/'vulkan_gui_pipeline_runtime_native.py',PACKAGE/'scripts/vulkan-gui-pipeline-runtime-build.py',HERE/'vulkan_gui_pipeline_runtime_yield_build.py',N.N.__file__)]]
    bypath={}
    for row in refs:
        key=row['path'].casefold();S.need(key not in bypath or bypath[key]==row,'No conflicting Source test input');bypath[key]=row;S.checked(row)
    for row in bypath.values():S.checked(row)
    value=dict(verified=True,Source_only=True,source_verification=pref,groups=groups,negative_cases=len(rejected)+len(operand_cases)+4,
        inputs=list(bypath.values()),inputs_before_after_equal=True,ML_LINK_Native_GPU_Guest=False,full_game_ready=False)
    print(json.dumps(S.save(args.receipt,value)),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source-verification',type=Path,required=True);p.add_argument('--receipt',type=Path,required=True)
    main(p.parse_args())
