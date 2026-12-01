"""Prepare first;only explicit Root flags execute ML/LINK or the Native host."""
from pathlib import Path
import argparse
import importlib.util
import json
import subprocess
import sys
import traceback

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
PACKAGE=HERE.parent
FIXTURE_TEMPLATE=PACKAGE/'tests/fixtures/vulkan_ui_uniform_upload.asm'
NATIVE_RUNNER=PACKAGE/'tests/vulkan_ui_uniform_upload_native.py'
spec=importlib.util.spec_from_file_location('ubo687_Source',HERE/'vulkan-ui-uniform-upload-source.py');S=importlib.util.module_from_spec(spec);spec.loader.exec_module(S)
TOOLS=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
SDK=Path('C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64')
HELPER_EXPORTS={'fixture_ubo_copy_'+n for n in('open','record','read','close')}|{'fixture_ubo_resolve',
    'fixture_ubo_fault_mode','fixture_ubo_fault_calls','fixture_ubo_invalid_releases','fixture_ubo_release_calls'}
LOWER_EXPORTS={'boom_vulkan_frame_base_'+n for n in('init','open','close','pump','clear_read','present')}|{
    'boom_vulkan_frame_owner_'+n for n in('init','attach','child_acquire','child_release','begin','end','abort','status','pump','close')}|{
    'boom_vulkan_frame_record_acquire','boom_vulkan_frame_record_release'}
CPU_EXPORTS={'boom_ui_uniform_'+n+'_v1'for n in('input_size','snapshot_size','snapshot_write','snapshot_acquire')}


def fixture_source(assembly):
    header=assembly.split('.code\n',1)[0]
    fs=S.procedures(assembly)
    memory=fs['uu_memory'].replace('uu_memory','fu_memory')
    buffer=fs['uu_buffer'].replace('uu_buffer','fu_buffer').replace('uu_memory','fu_memory')
    template=(FIXTURE_TEMPLATE).read_text()
    need=S.need
    need(all(template.count(m)==1 for m in('; @MACROS_AND_DISPATCH@','; @MEMORY_HELPER@','; @BUFFER_HELPER@')),'Fixture exact placeholders')
    text=template.replace('; @MACROS_AND_DISPATCH@',header).replace('; @MEMORY_HELPER@',memory).replace('; @BUFFER_HELPER@',buffer)
    inverse=text.replace(header,'; @MACROS_AND_DISPATCH@').replace(memory,'; @MEMORY_HELPER@').replace(buffer,'; @BUFFER_HELPER@')
    need(inverse==template,'Complete GPU fixture template inverse')
    need('vkCmdCopyBuffer'in text and 'mov DWORD PTR [rsp+112],04000h'in text and
         'mov DWORD PTR [rsp+116],0800h'in text and 'mov DWORD PTR [rsp+116],02000h'in text,
         'Actual GPU copy and HOST->TRANSFER->HOST dependencies')
    return text,dict(complete_template_inverse=True,production_memory_helper=fs['uu_memory'],
        production_buffer_helper=fs['uu_buffer'],fixture_memory_helper=memory,fixture_buffer_helper=buffer,
        real_copy_scope_only=True,queue_submit_or_present_in_fixture=False)


def fault_source(assembly):
    changes=[('EXTERN GetCurrentThreadId:PROC\n','EXTERN GetCurrentThreadId:PROC\nEXTERN fixture_ubo_resolve:PROC\n'),
        (' call QWORD PTR [rbx+UU_SNAPSHOT+56]\n',
         ' mov r8,[rbx+UU_SNAPSHOT+56]\n call fixture_ubo_resolve\n')]
    out=assembly
    for a,b in changes:
        S.need(out.count(a)==1,'Sole Source fault resolver seam');out=out.replace(a,b)
    inverse=out
    for a,b in reversed(changes):inverse=inverse.replace(b,a)
    S.need(inverse==assembly,'Complete source-instrumented fault variant inverse')
    return out,dict(changes=changes,complete_production_Source_inverse=True,
        instrumented_Source_fixture_only=True,production_or_GPU_proof_object=False)


def execute(command,log):
    with Path(log).open('xb')as f:
        p=subprocess.run([str(x)for x in command],stdout=f,stderr=subprocess.STDOUT,timeout=90,
                         creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    S.save(Path(log).with_suffix('.result.json'),dict(exit_code=p.returncode,natural_termination=True))
    S.need(p.returncode==0,'Root build failed;preserve exact first log '+str(log))


def build(args):
    out=S.fresh(args.output)
    try:
        source_ref=S.artifact(args.source_verification);proof=S.read(source_ref)
        S.need(proof['verified']and proof['source_only']and proof['abi']==S.ABI,'Exact new687 Source contract')
        asm=S.checked(proof['assembly']).read_text();S.need(asm==S.checked(proof['canonical_assembly']).read_text(),'Identical actual/canonical Source')
        S.audit(asm)
        lc_ref,lv_ref=S.artifact(args.lower_candidate),S.artifact(args.lower_verification)
        lc,lv=S.read(lc_ref),S.read(lv_ref)
        S.need(lv['verified']and lv['candidate']==lc_ref and lv['complete_COFF_equal']and lv['complete_PE_byte_equal']and
            lv['inputs_before_after_equal']and lc['old_combined_object_linked']is False and
            lc['record_guard_abi']['stamp']==0x31475256,'Actual repaired653 lower pair/Win32 provenance')
        S.need(len(lc['units'])==2 and {u['role']for u in lc['units']}=={'vulkan-graphics-frame-owner-v2','win32-hidden-window-owner'},'One lower+one Win32')
        cpu_ref=S.artifact(args.uniform_machine);cpu=S.read(cpu_ref)
        contract=S.read(proof['contract'])
        S.need(cpu['verified']and cpu['complete_nondebug_COFF_equal']and cpu['inputs_before_after_equal']and
            cpu['contract']['digest']==contract['uniform_contract']['digest'],'Actual667 object/identical contract')
        cpu_actual=next(u for u in cpu['units']if u['mode']=='actual');cpu_canon=next(u for u in cpu['units']if u['mode']=='canonical')
        uniform_source=S.read(contract['uniform_Source'])
        S.need(cpu_actual['assembly']['digest']==uniform_source['assembly']['digest'],'Existing667 actual ASM is sameformalSource')
        reused_actual=[u['object']for u in lc['units']]+[cpu_actual['object']]
        reused_canon=[u['canonical_object']for u in lc['units']]+[cpu_canon['object']]
        direct=[source_ref,proof['contract'],proof['helper_Source_inverse'],proof['assembly'],proof['canonical_assembly'],
            lc_ref,lv_ref,cpu_ref,S.artifact(__file__),S.artifact(S.__file__),S.artifact(NATIVE_RUNNER),
            S.artifact(FIXTURE_TEMPLATE),S.artifact(sys.executable)]+proof['inputs']+reused_actual+reused_canon
        helper,helper_inverse=fixture_source(asm);fault,fault_inverse=fault_source(asm)
        hdir=out/'fixture';hdir.mkdir();ha=S.save(hdir/'copy-fixture.asm',helper);hinv=S.save(hdir/'Source-inverse.json',helper_inverse)
        fdir=out/'fault';fdir.mkdir();fa=S.save(fdir/'fault-variant.asm',fault);finv=S.save(fdir/'Source-inverse.json',fault_inverse)
        direct += [ha,hinv,fa,finv]
        ml,link=Path(args.tools_dir)/'ml64.exe',Path(args.tools_dir)/'link.exe'
        libs=[Path(args.sdk_lib)/(n+'.lib')for n in('kernel32','user32')]
        direct += [S.artifact(p)for p in(ml,link,*libs)]
        plans=[]
        for mode in('actual','canonical'):
            d=out/mode;d.mkdir();a=S.save(d/'uniform-upload.asm',asm);obj=d/'uniform-upload.obj'
            plans.append(dict(role='production-'+mode,assembly=a,object=str(obj),command=[str(ml),'/nologo','/c','/Fo'+str(obj),a['path']]))
        ho=hdir/'copy-fixture.obj';fo=fdir/'fault-variant.obj'
        plans += [dict(role='Root-fixture',assembly=ha,object=str(ho),command=[str(ml),'/nologo','/c','/Fo'+str(ho),ha['path']]),
            dict(role='Source-instrumented-fault',assembly=fa,object=str(fo),command=[str(ml),'/nologo','/c','/Fo'+str(fo),fa['path']])]
        exports=S.EXPORTS|LOWER_EXPORTS|CPU_EXPORTS|HELPER_EXPORTS
        dll=out/'uniform-upload-native.dll';fdll=out/'uniform-upload-fault-native.dll'
        common=['/NOLOGO','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/INCREMENTAL:NO','/DYNAMICBASE','/NXCOMPAT','/BREPRO']
        links=[]
        for image,newobj in((dll,Path(plans[0]['object'])),(fdll,fo)):
            cmd=[str(link),*common,'/OUT:'+str(image),str(newobj),str(ho),*[r['path']for r in reused_actual],
                *map(str,libs),*['/EXPORT:'+n for n in sorted(exports)]]
            links.append(dict(image=str(image),command=cmd))
        native=[str(Path(sys.executable)),'-B','-I',str(NATIVE_RUNNER),'--execute-root-native','--machine-verification',
                str(out/'verification.json'),'--output',str(out/'native-a')]
        reused_production=None
        if args.reuse_production:
            reused_production_ref=S.artifact(args.reuse_production);reused_production=S.read(reused_production_ref)
            S.need(reused_production['verified']and reused_production['source_verification']==source_ref and
                reused_production['complete_production_COFF_pair_equal'],'Explicit prior production pair reuse')
            direct += [reused_production_ref]+[r[k]for r in reused_production['production_units']for k in('assembly','object')]
            for mode,row in zip(('actual','canonical'),reused_production['production_units']):
                S.need(row['mode']==mode and row['assembly']['digest']==proof['assembly']['digest'],'Reused production Source exact')
                S.checked(row['object'])
            links[0]['command']=[reused_production['production_units'][0]['object']['path']if x==plans[0]['object']else x for x in links[0]['command']]
        plan=dict(verified=True,source_verification=source_ref,abi=S.ABI,Source_only=not args.execute_root,
            assembly_plans=plans,link_plans=links,reused_actual=reused_actual,reused_canonical=reused_canon,
            helper_Source_inverse=hinv,fault_Source_inverse=finv,native_command=native,
            actual_canonical_production_ML_planned=2,Root_fixture_ML_planned=1,Source_instrumented_fault_ML_planned=1,
            LINK_planned=2,production_pair_reused=bool(reused_production),only_production_COFF_pair_compared=True,complete_PE_pair_not_claimed=True,
            original_Java_GUI_or_shader_fetch=False,inputs=direct)
        for r in direct:S.checked(r)
        S.save(out/'build-plan.json',plan)
        if not args.execute_root:return S.artifact(out/'build-plan.json')
        execute_plans=plans[:2]if args.production_only else (plans[2:]if reused_production else plans)
        for p in execute_plans:
            S.save(Path(p['object']).with_suffix('.command.json'),p['command'])
            execute(p['command'],Path(p['object']).with_suffix('.assembler.log'))
        C=S.module('ubo687_complete_COFF',S.ROOT/'scripts/jimage-owner-candidate.py');direct.append(S.artifact(C.__file__))
        production_units=reused_production['production_units']if reused_production else[
            dict(mode=p['role'].removeprefix('production-'),assembly=p['assembly'],object=S.artifact(p['object']))for p in plans[:2]]
        if not reused_production:
            actual=C.normalized_coff(Path(plans[0]['object']));canonical=C.normalized_coff(Path(plans[1]['object']))
            S.need(actual==canonical and set(actual['exports'])==S.EXPORTS and set(actual['imports'])==S.IMPORTS,
                   'Complete production pair/interface')
        if args.production_only:
            for r in direct:S.checked(r)
            return S.save(out/'production-verification.json',dict(verified=True,source_verification=source_ref,abi=S.ABI,
                production_units=production_units,complete_production_COFF_pair_equal=True,
                actual_ML64_invocations=2,actual_LINK_invocations=0,Native_GPU_executed=False,
                inputs=direct,inputs_before_after_equal=True,remaining_fixture_and_Link_not_executed=True))
        for p in links:
            S.save(Path(p['image']).with_suffix('.link-command.json'),p['command']);execute(p['command'],Path(p['image']).with_suffix('.link.log'))
        for r in direct:S.checked(r)
        return S.save(out/'verification.json',dict(verified=True,source_verification=source_ref,abi=S.ABI,
            production_units=production_units,
            helper_unit=dict(assembly=ha,object=S.artifact(ho)),fault_unit=dict(assembly=fa,object=S.artifact(fo)),
            helper_Source_inverse=hinv,fault_Source_inverse=finv,DLL=S.artifact(dll),fault_DLL=S.artifact(fdll),
            complete_production_COFF_pair_equal=True,complete_PE_pair_equal=False,
            reused_lower_candidate=lc_ref,reused_lower_verification=lv_ref,reused_uniform_machine=cpu_ref,
            reused_actual_objects=reused_actual,reused_production= S.artifact(args.reuse_production)if args.reuse_production else None,
            actual_ML64_invocations=2 if reused_production else 4,actual_LINK_invocations=2,
            Native_GPU_executed=False,shader_fetch_GUI_or_Java=False,inputs=direct,inputs_before_after_equal=True,native_command=native))
    except BaseException as error:
        S.save(out/'first-failure.json',dict(verified=False,error=repr(error),traceback=traceback.format_exc()))
        raise


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in('source-verification','lower-candidate','lower-verification','uniform-machine','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--tools-dir',type=Path,default=TOOLS);p.add_argument('--sdk-lib',type=Path,default=SDK)
    p.add_argument('--production-only',action='store_true');p.add_argument('--reuse-production',type=Path)
    p.add_argument('--execute-root',action='store_true');a=p.parse_args();print(json.dumps(build(a)),flush=True)
