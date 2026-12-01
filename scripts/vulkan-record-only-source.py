"""Pure Source producer for the661 canonical-journal record-only ASM provider.

It never runs ML/LINK/native/GPU. Selected647 resource functions are privately
namespaced, byte-invertible projections, not imported old private symbols.
Original641 modules/data are supplied by the existing blit Source validator.
"""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import re
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = next(p for p in (HERE, *HERE.parents) if (p/'native/providers/vulkan_blit_screen.asm.inc').exists())
KERNEL = (HERE/'vulkan_record_only.asm.inc') if (HERE/'vulkan_record_only.asm.inc').exists() else ROOT/'native/providers/vulkan_record_only.asm.inc'
OLD = ROOT/'native/providers/vulkan_blit_screen.asm.inc'
POOL = 'boom_vulkan_blit_record_pool'
COORDINATOR_OPERATIONS = ('init','open','begin','seed_rgba','finish','abort','retry_release','close','status')
RENDERER_OPERATIONS = ('init','open','prepare','draw','retry_release','collect','close','status')
EXPORTS = {POOL} | {'boom_vulkan_record_coordinator_'+n for n in COORDINATOR_OPERATIONS} | {'boom_vulkan_blit_record_'+n for n in RENDERER_OPERATIONS}
IMPORTS = {'GetCurrentThreadId','boom_vulkan_frame_record_acquire','boom_vulkan_frame_record_release'} | {'boom_vulkan_frame_owner_'+n for n in ('status','child_acquire','child_release','begin','end','abort')}
SELECTED = ('bs_zero','bs_disjoint','bs_pool','bs_header','bs_enter','bs_current','bs_vk_error','bs_memory',
            'bs_buffer','bs_view','bs_image','bs_framebuffer','bs_pipeline','bs_descriptors','bs_limits',
            'boom_vulkan_blit_screen_init','boom_vulkan_blit_screen_open','bs_barrier','bs_host_upload_barrier',
            'bs_transient_close','bs_resources_close','boom_vulkan_blit_screen_close')
ABI = dict(version=1, coordinator_bytes=16384, renderer_bytes=16384, embedded_resource_offset=4096,
    snapshot_version=2, snapshot_bytes=768, frame_version=2, frame_bytes=128, guard_version=1, guard_bytes=192,
    guard_stamp=0x31475256, request_bytes=128, receipt_bytes=96, status_bytes=128,
    coordinator_snapshot=512, coordinator_status=1280, coordinator_frame=2048, coordinator_guard=2176,
    coordinator_registry=4096, registry_stride=128, registry_capacity=16,
    coordinator_journal=8192, journal_stride=96, journal_capacity=64,
    renderer_guard=3072, renderer_tickets=8192, ticket_stride=256, ticket_capacity=16,
    complete_frame_guard_owned_by='canonical coordinator until explicit seal/release',
    commands_recorded_receipt_only=True, implicit_blit_clear=False, original_Java_adapter=False,
    original_GUI_equivalence=False, full_game_ready=False)

def check(value, message):
    if not value: raise ValueError(message)

def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    result=importlib.util.module_from_spec(spec);spec.loader.exec_module(result);return result

def digest(text): return hashlib.sha256(text.encode()).hexdigest()

def artifact(path):
    p=Path(path).resolve();b=p.read_bytes()
    return dict(path=str(p),digest=dict(size=len(b),sha256=hashlib.sha256(b).hexdigest()))

def checked(ref):
    check(artifact(ref['path'])==ref,'changed direct input: '+ref['path']);return Path(ref['path'])

def save(path,value):
    with Path(path).open('x',encoding='utf-8',newline='\n') as f:
        f.write(value if isinstance(value,str) else json.dumps(value,indent=2)+'\n')
    return artifact(path)

def function(text,name,macro='BS'):
    leaf=re.search(r'^'+re.escape(name)+r' PROC (?:PRIVATE|PUBLIC)\n.*?^'+re.escape(name)+r' ENDP$',text,re.M|re.S)
    if leaf:return leaf.group()+'\n'
    m=re.search(r'^'+macro+r'_FRAME '+re.escape(name)+r',\d+(?:,(?:PUBLIC|PRIVATE))?\n.*?^ '+macro+r'_RETURN '+re.escape(name)+r',\d+$',text,re.M|re.S)
    check(m is not None,'complete function required: '+name)
    return m.group()+'\n'

RENAMES = [('boom_vulkan_blit_screen_init','brs_owner_init'),('boom_vulkan_blit_screen_open','brs_owner_open'),
           ('boom_vulkan_blit_screen_close','brs_owner_close'),('boom_vulkan_blit_screen_pool',POOL),
           ('bs_','brs_'),('BS_','RS_'),('BF_','RF_')]

def rename(text):
    for before,after in RENAMES:text=text.replace(before,after)
    return text.replace(',PUBLIC\n',',PRIVATE\n')

def projection(old):
    check(type(old) is str and old.endswith('\n') and '\r' not in old,'normalized old source required')
    header=old.split('.code\n',1)[0]+'.code\n'
    for n in ('begin','end','abort'):
        line='EXTERN boom_vulkan_frame_owner_'+n+':PROC\n'
        check(header.count(line)==1,'exact old import seam');header=header.replace(line,'')
    macro=re.search(r'^BS_DESTROY MACRO .*?^ENDM$',old,re.M|re.S)
    check(macro is not None,'complete resource destroy macro')
    pieces=[header]+[function(old,n) for n in SELECTED]+[macro.group()+'\n']
    # Macro must precede expansion in the resource-close procedure.
    pieces.insert(pieces.index(function(old,'bs_resources_close')),pieces.pop())
    result='; Private invertible resource projection; embedded Resource4096.\n'+''.join(rename(p)+'\n' for p in pieces)
    checks=[dict(original_SHA256=digest(p),projected_SHA256=digest(rename(p)),original=p,projected=rename(p)) for p in pieces]
    for p in checks:
        check(result.count(p['projected'])==1,'unambiguous projected piece')
        check(digest(p['original'])==p['original_SHA256'],'whole original piece inverse')
    return result,dict(schema='source_only_private_647_projection_v1',original_SHA256=digest(old),
        projected_SHA256=digest(result),complete_original_source=old,pieces=checks,selected_functions=list(SELECTED),
        excluded_functions=[n for n in re.findall(r'^(?:BS_FRAME (\w+),|(?:\w+ PROC))',old,re.M) if n and n not in SELECTED],
        original_private_functions_imported=False,old_public_draw_end_abort_paths_included=False)

def commands(old):
    body=function(old,'bs_draw_target')
    changes=[('BS_FRAME bs_draw_target,224','BR_FRAME brr_draw_load_template,224'),
             ('BS_RETURN bs_draw_target,224','BR_RETURN brr_draw_load_template,224'),
             ('BS_ZERO','BR_ZERO'),('[rbx+1832]','[rbx+BR_FRAME_VIEW+40]'),
             ('[rbx+176]','[rbx+BR_RESOURCE+176]'),('[rbx+168]','[rbx+BR_RESOURCE+168]'),
             ('[rbx+248]','[rbx+BR_RESOURCE+248]'),('[rbx+BF_','[rbx+BR_RESOURCE+RF_')]
    actual=body
    for a,b in changes:actual=actual.replace(a,b)
    inverse=actual
    for a,b in reversed(changes):inverse=inverse.replace(b,a)
    check(inverse==body,'complete nine-command original template inverse')
    record=function(old,'bs_record')
    begin=' mov rcx,rbx\n call bs_host_upload_barrier\n'
    check(record.count(begin)==1 and record.count('bs_record_targets:\n')==1,'one original upload seam')
    upload=record.split(begin,1)[1].split('bs_record_targets:\n',1)[0]
    skip=' cmp DWORD PTR [rbx+348],5\n je bs_record_targets\n'
    check(upload.startswith(skip),'original conditional-upload state seam')
    upload=begin+upload[len(skip):]
    actual_upload='BR_FRAME brr_source_upload,240\n mov rbx,rcx\n add rbx,BR_RESOURCE\n'+rename(upload)+' BR_RETURN brr_source_upload,240\n'
    return actual+'\n'+actual_upload,dict(original_draw=body,actual_draw=actual,draw_changes=changes,
        original_upload=upload,actual_upload=actual_upload,whole_draw_inverse=True,whole_upload_body_inverse=True)

def funcs(text):
    result={}
    for name in re.findall(r'^(?:BR|RS)_FRAME (\w+),\d+|^(\w+) PROC (?:PRIVATE|PUBLIC)$',text,re.M):
        n=name[0] or name[1];check(n not in result,'unique procedure '+n)
        result[n]=function(text,n,'BR' if re.search(r'^BR_FRAME '+re.escape(n)+',',text,re.M) else 'RS')
    return result

def audit(text,control,old,projected,cmds):
    fs=funcs(text);names=set(fs)
    check(all(n in fs for n in ('brr_enter','brr_enter_recovery','brr_validate_inputs','brr_bind_prepared_ticket',
          'brr_prepare_target','brr_publish_recorded_receipt','brr_rollback_unrecorded')),'all seven actual helpers exist')
    exports=set(re.findall(r'^PUBLIC (\w+)$',text,re.M))
    check(exports==EXPORTS,'exact finite export catalogue')
    imports=set(re.findall(r'^EXTERN (\w+):PROC$',text,re.M));check(imports==IMPORTS,'exact public import catalogue')
    calls=[n for n in re.findall(r'^ call (\w+)$',text,re.M) if n!='r12']
    check(sum(b.count(' call r12\n') for b in fs.values())==fs['brs_limits'].count(' call r12\n')==2,
          'only two inherited limits-query indirect-register calls')
    check(set(calls)<=names|imports,'all direct helper dependencies implemented: '+repr(set(calls)-names-imports))
    labels=set(re.findall(r'^(\w+):$',text,re.M))
    jumps=re.findall(r'^ j\w+ (\w+)$',text,re.M)
    check(set(jumps)<=labels,'all named branch targets implemented')
    for n,body in fs.items():
        frame=re.search(r'^(?:BR|RS)_FRAME '+n+r',(\d+)',body,re.M)
        if frame:
            size=int(frame[1]);check(size>=32 and size%16==0,'Win64 seven-push call alignment: '+n)
            check(re.search(r'^ (?:BR|RS)_RETURN '+n+','+str(size)+'$',body,re.M),'matching FRAME return '+n)
    check(not re.search(r'^\.(?:data|data\?|bss)\b',text,re.M|re.I),'no mutable module globals')
    check('r13_dummy' not in text,'no placeholder instruction')
    check(projected in text and cmds in text,'complete produced pieces present')
    check('mov DWORD PTR [rsp+196],2' in fs['brs_pipeline'] and
          'mov DWORD PTR [rsp+204],2' in fs['brs_pipeline'] and
          'mov DWORD PTR [rsp+208],2' in fs['brs_pipeline'],'LOAD renderpass with color layout2')
    check('mov DWORD PTR [rsp+188]' not in fs['brs_pipeline'],'LOAD0 preserved in zeroed attachment')
    check('mov DWORD PTR [rsp+328],01400h' in fs['brs_pipeline'] and
          'mov DWORD PTR [rsp+336],01100h' in fs['brs_pipeline'] and
          'mov DWORD PTR [rsp+340],0180h' in fs['brs_pipeline'],'transfer/color-write to LOAD color-read/write visibility')
    check('brs_color_attachment DWORD 0,1,0,0,1,0,0,7' in text,'RGB-only write mask and disabled blending')
    # Build direct call closure from record_draw. Only own LOAD template, source
    # upload/barriers, target construction and public status are reachable.
    pending=['boom_vulkan_blit_record_draw'];reachable=set()
    while pending:
        n=pending.pop()
        if n in reachable:continue
        reachable.add(n)
        pending += [m for m in re.findall(r'^ call (\w+)$',fs.get(n,''),re.M) if m in names]
    forbidden=['boom_vulkan_frame_owner_'+n for n in ('begin','end','abort','child_acquire','child_release')]
    for n in reachable:
        b=fs[n];check(not any('call '+f+'\n' in b for f in forbidden),'no frame lifecycle from draw: '+n)
        check(not any(s in b for s in ('RF_CmdClearColorImage','RF_UpdateDescriptorSets','vkQueue','vkBeginCommandBuffer','vkEndCommandBuffer')),'no clear/descriptor mutation/queue/CB lifecycle from draw: '+n)
    draw=fs['boom_vulkan_blit_record_draw']
    check(draw.index('call brr_prepare_target')<draw.index('mov DWORD PTR [r15],2')<draw.index('call brr_source_upload')<draw.index('call brr_draw_load_template')<draw.index('call brr_publish_recorded_receipt'),'fallible prepare before pin/intent before commands before receipt')
    check('inc DWORD PTR [r13+92]' in draw and 'mov DWORD PTR [rsi],2' in draw,'source pins and ordered journal published before commands')
    check('mov DWORD PTR [r12+136],1' in draw and 'mov DWORD PTR [r12+136],0' in draw,'owned pass enter/exit journal')
    release=fs['bc_release_locked']
    check(release.index('mov DWORD PTR [rbx+12],4')<release.index('call boom_vulkan_frame_record_release')<release.index('mov DWORD PTR [rbx+128],0'),'seal and exact release before lease clear')
    check('lea rdx,[rbx+BC_GUARD]' in release and 'mov DWORD PTR [rbx+132],1' in release,'persistent packet and retained release retry')
    check('call bc_release_locked' not in draw,'coordinator retains exclusive pass/CB capability between draws')
    check('call boom_vulkan_frame_record_acquire' in fs['boom_vulkan_record_coordinator_begin'],'real canonical guard acquisition')
    check('cmp DWORD PTR [rbx+BC_STATUS+44],3' in fs['bc_recording'] and
          'cmp DWORD PTR [rbx+BC_STATUS+36],0' in fs['bc_recording'],'actual public status phase44/lost36')
    check('call bc_retire' in fs['boom_vulkan_record_coordinator_finish'] and
          'mov edx,1\n call bc_retire' in fs['boom_vulkan_record_coordinator_finish'],'only exact successful end commits source visibility')
    check('mov edx,1\n call bc_retire' not in fs['boom_vulkan_record_coordinator_abort'],'abort never publishes upload ready')
    check('mov DWORD PTR [rdi+88],3' in fs['bc_retire'],'pending upload poison on abort/unknown')
    check('call bc_idle' in fs['brr_collect_locked'] and 'cmp DWORD PTR [r14],2' in fs['brr_collect_locked'] and 'cmp DWORD PTR [r14],3' in fs['brr_collect_locked'],'same-epoch idle and no command-intent premature collect')
    close=fs['boom_vulkan_blit_record_close'];check(close.index('call brr_collect_locked')<close.index('call brs_owner_close')<close.index('call brs_zero'),'retire target refs then close descriptor/source child then unregister issuer')
    opened=fs['boom_vulkan_blit_record_open']
    check(opened.index('call bc_idle')<opened.index('mov rdx,rbx\n mov r8d,16384\n call bc_span')<opened.index('brr_open_ticket_zero:')<opened.index('call brr_span')<opened.index('call brs_owner_open'),'complete owner revalidation and untouched tickets before any resource open')
    check('cmp DWORD PTR [r14],1\n je brr_collect_allowed' in fs['brr_collect_locked'] and 'cmp DWORD PTR [r14],4\n je brr_collect_allowed' in fs['brr_collect_locked'] and 'cmp DWORD PTR [r14],5\n jne brr_collect_bad' in fs['brr_collect_locked'],'collect accepts only explicit issued/completed/aborted ticket states')
    receipt=fs['brr_publish_recorded_receipt'];check('mov DWORD PTR [r8+88],1' in receipt and 'mov DWORD PTR [r8+92],0' in receipt,'commands only, no submission/pixels-ready receipt')
    return dict(procedures=len(fs),complete_direct_dependencies=True,complete_named_branches=True,
        reachable_draw_procedures=sorted(reachable),exports=sorted(exports),imports=sorted(imports),
        old_resource_projection_inverse=True,old_draw_and_upload_inverse=True,
        source_guards_only=True,machine_verified=False,native_verified=False,GPU_verified=False)

def build(output,shader_manifest,lower_candidate,lower_verification,control=None):
    out=Path(output).resolve();check(out.is_relative_to(ROOT/'.boom') and not out.exists(),'fresh ignored project output')
    B=module('record_source_original_blit',ROOT/'scripts/vulkan-blit-screen-source.py')
    G=module('record_source_guard',ROOT/'scripts/vulkan-record-guard-source.py')
    lc=json.loads(Path(lower_candidate).read_text());lv=json.loads(Path(lower_verification).read_text())
    check(lv['verified'] and lv['complete_COFF_equal'] and lv['complete_PE_byte_equal'] and
          lv['candidate']==artifact(lower_candidate),'verified653 actual/canonical lower authority')
    check(lc['record_guard_abi']==G.ABI and lc['old_combined_object_linked'] is False,'VRG1 full-packet ABI required')
    check(len(lc['units'])==2,'one combined lower + unchanged Win32 unit only')
    # Historical653 receipts include their then-unpublished documentation. A
    # later publication changes .md, without changing the frozen machine unit.
    # Keep that historic identity visible; it is not a consumed code input or
    # an excuse to silently rebind any source/object/tool/library dependency.
    historic_documents=[]
    for r in lc['inputs']:
        if Path(r['path']).suffix.lower()=='.md':
            historic_documents.append(dict(historical=r,current=artifact(r['path']),consumed_by_this_source=False))
        else:checked(r)
    for u in lc['units']:
        for k in ('assembly','object','canonical_assembly','canonical_object'):checked(u[k])
    m=json.loads(Path(shader_manifest).read_text());sm=json.loads(checked(m['source_model']).read_text())
    for r in m['inputs']:checked(r)
    raw={u['stage']:checked(u['SPIRV']).read_bytes() for u in m['units']}
    for u in m['units']:check(raw[u['stage']]==checked(u['canonical_SPIRV']).read_bytes(),'whole actual/canonical original module bytes')
    model=B.project(m,sm,raw['vertex'],raw['fragment'])
    old=OLD.read_text(encoding='utf-8');control=KERNEL.read_text(encoding='utf-8') if control is None else control
    projected,inverse=projection(old);cmds,cmd_inverse=commands(old)
    assets=B.data_assembly(model).replace(B.POOL,POOL).replace('bls_','brr_asset_')
    text='option casemap:none\n'+projected+'\n'+control+'\n'+cmds+'\n'+assets+'\nEND\n'
    facts=audit(text,control,old,projected,cmds)
    inputs=[artifact(p) for p in (__file__,KERNEL,OLD,B.__file__,G.__file__,ROOT/'scripts/vulkan-shader-source.py',shader_manifest,lower_candidate,lower_verification)]
    inputs += m['inputs']
    out.mkdir(parents=True)
    refs={}
    for n,value in [('record-only.asm',text),('record-only-canonical.asm',text),('resource-projection.asm.inc',projected),
                    ('record-commands.asm.inc',cmds),('source-inverse.json',inverse),('command-inverse.json',cmd_inverse),
                    ('original-blit-model.json',model)]:refs[n]=save(out/n,value)
    model_ref=save(out/'source-model.json',dict(schema='ASM_canonical_journal_record_only_source_v1',abi=ABI,
        control_SHA256=digest(control),original_resource_SHA256=digest(old),complete_private_resource_inverse=True,
        complete_draw_and_upload_inverse=True,coordinator_issuer_real_commands=True,caller_content_flags_admitted=False,
        source_only=True,machine_verified=False,native_verified=False,GPU_verified=False,original_Java_adapter=False,
        original_GUI_equivalence=False,full_game_ready=False,remaining_shader_profiles=['rendertype_gui','rendertype_gui_overlay',
        'position','position_color','position_tex','position_tex_color','rendertype_text']))
    for r in inputs:checked(r)
    proof=save(out/'verification.json',dict(verified=True,source_only=True,abi=ABI,inputs=inputs,source_model=model_ref,
        assembly=refs['record-only.asm'],canonical_assembly=refs['record-only-canonical.asm'],resource_inverse=refs['source-inverse.json'],
        command_inverse=refs['command-inverse.json'],original_blit_model=refs['original-blit-model.json'],facts=facts,
        lower_candidate=artifact(lower_candidate),lower_verification=artifact(lower_verification),lower_units=lc['units'],
        inputs_before_after_equal=True,historical_nonconsumed_document_epochs=historic_documents,
        machine_verified=False,native_verified=False,GPU_verified=False,
        original_Java_adapter=False,full_game_ready=False))
    return dict(verification=proof,assembly=refs['record-only.asm'],canonical_assembly=refs['record-only-canonical.asm'])

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('output','shader-manifest','lower-candidate','lower-verification'):p.add_argument('--'+n,type=Path,required=True)
    print(json.dumps(build(**vars(p.parse_args()))))
