"""Root-only two-ML/one-LINK plan for the finite original GUI shader renderer."""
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
sp=importlib.util.spec_from_file_location('gui691_build_Source',HERE/'vulkan-gui-pipeline-runtime-source.py');S=importlib.util.module_from_spec(sp);sp.loader.exec_module(S)
TOOLS=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
SDK=Path('C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64')


def execute(command,log):
    with Path(log).open('xb')as f:
        p=subprocess.run(command,stdout=f,stderr=subprocess.STDOUT,timeout=90,
                         creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    S.save(Path(log).with_suffix('.result.json'),dict(exit_code=p.returncode,natural_termination=True))
    S.need(p.returncode==0,'Preserve Root first failure '+str(log))


def build(args):
    out=Path(args.output).resolve();S.need(not out.exists()and out.is_relative_to(S.ROOT/'.boom'),'Fresh ignored build output');out.mkdir(parents=True)
    try:
        source_ref=S.artifact(args.source_verification);proof=S.read(source_ref)
        S.need(proof['verified']and proof['Source_only']and proof['abi']==S.ABI,'Exact GUI Source recipe')
        asm=S.checked(proof['assembly']).read_text();S.need(asm==S.checked(proof['canonical_assembly']).read_text(),'Complete identical Source TU')
        S.audit(asm)
        reused_ref=S.artifact(args.uniform_machine);reused=S.read(reused_ref)
        S.need(reused['verified']and reused['complete_production_COFF_pair_equal']and reused['inputs_before_after_equal'],'Existing actual lower/Win32/667/690 pair authority')
        reused_objects=[*reused['reused_actual_objects'],reused['production_units'][0]['object']]
        S.need(len(reused_objects)==4 and len({r['path'].casefold()for r in reused_objects})==4,'Four distinct existing runtime objects')
        formal_ubo=S.read(proof['UBO_Source'])
        S.need(reused['production_units'][0]['assembly']['digest']==formal_ubo['assembly']['digest'],'Actual reused690 object exact formal emitted Source')
        ml,link=TOOLS/'ml64.exe',TOOLS/'link.exe';libs=[SDK/(n+'.lib')for n in('kernel32','user32')]
        refs=[source_ref,proof['assembly'],proof['canonical_assembly'],proof['helper_Source_inverse'],
            S.artifact(__file__),S.artifact(S.__file__),S.artifact(PACKAGE/'tests/vulkan_gui_pipeline_runtime_native.py'),reused_ref,*reused_objects,
            *proof['inputs'],*[S.artifact(p)for p in(ml,link,*libs,sys.executable)]]
        plans=[]
        for mode in('actual','canonical'):
            d=out/mode;d.mkdir();a=S.save(d/'gui-pipeline.asm',asm);obj=d/'gui-pipeline.obj'
            plans.append(dict(mode=mode,assembly=a,object=str(obj),command=[str(ml),'/nologo','/c','/Fo'+str(obj),a['path']]))
        exports=S.EXPORTS|{'boom_ui_uniform_upload_'+n+'_v1'for n in('init','open','close','status','view_acquire','view_release')}|{
            'boom_ui_uniform_'+n+'_v1'for n in('input_size','snapshot_size','snapshot_write','snapshot_acquire')}|{
            'boom_vulkan_frame_base_'+n for n in('init','open','close')}|{
            'boom_vulkan_frame_owner_'+n for n in('init','attach','close','status')}
        dll=out/'gui-pipeline-native.dll'
        command=[str(link),'/NOLOGO','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/INCREMENTAL:NO','/DYNAMICBASE','/NXCOMPAT',
                 '/BREPRO','/OUT:'+str(dll),plans[0]['object'],*[r['path']for r in reused_objects],*map(str,libs),
                 *['/EXPORT:'+n for n in sorted(exports)]]
        native=[sys.executable,'-B','-I',str(PACKAGE/'tests/vulkan_gui_pipeline_runtime_native.py'),'--execute-root-native','--machine-verification',
                str(out/'verification.json'),'--stale-machine-verification',str(out/'yield-a/verification.json'),
                '--output',str(out/'native-a')]
        for row in refs:S.checked(row)
        plan=dict(verified=True,Source_only=not args.execute_root,source_verification=source_ref,abi=S.ABI,
            production_assembly_plans=plans,reused_objects=reused_objects,LINK_command=command,native_command=native,
            ML64_planned=2,LINK_planned=1,complete_COFF_pair_planned=True,complete_PE_pair_not_claimed=True,
            original_GL_coordinate_or_Java_GUI=False,inputs=refs,inputs_before_after_equal=True)
        S.save(out/'plan.json',plan)
        if not args.execute_root:return S.artifact(out/'plan.json')
        for row in plans:
            S.save(Path(row['object']).with_suffix('.command.json'),row['command'])
            execute(row['command'],Path(row['object']).with_suffix('.assembler.log'))
        cpath=S.ROOT/'scripts/jimage-owner-candidate.py';spec=importlib.util.spec_from_file_location('gui691_complete_COFF',cpath)
        Cmod=importlib.util.module_from_spec(spec);spec.loader.exec_module(Cmod);refs.append(S.artifact(cpath))
        actual=Cmod.normalized_coff(plans[0]['object']);canonical=Cmod.normalized_coff(plans[1]['object'])
        S.need(actual==canonical and set(actual['exports'])==S.EXPORTS and set(actual['imports'])==S.IMPORTS,'Complete new pair/closed public imports,exports')
        S.save(out/'link-command.json',command);execute(command,out/'link.log')
        for row in refs:S.checked(row)
        return S.save(out/'verification.json',dict(verified=True,source_verification=source_ref,abi=S.ABI,
            units=[dict(mode=r['mode'],assembly=r['assembly'],object=S.artifact(r['object']))for r in plans],
            DLL=S.artifact(dll),complete_COFF_pair_equal=True,complete_PE_pair_equal=False,
            reused_objects=reused_objects,reused_machine=reused_ref,ML64_invocations=2,LINK_invocations=1,
            native_command=native,Native_GPU_executed=False,original_Java_GUI_or_GL_coordinate=False,
            inputs=refs,inputs_before_after_equal=True))
    except BaseException as error:
        S.save(out/'first-failure.json',dict(verified=False,error=repr(error),traceback=traceback.format_exc()));raise


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source-verification',type=Path,required=True)
    p.add_argument('--uniform-machine',type=Path,default=S.ROOT/'.boom/vulkan-ui-uniform-upload-v687-a/machine-a/verification.json')
    p.add_argument('--output',type=Path,required=True);p.add_argument('--execute-root',action='store_true')
    print(json.dumps(build(p.parse_args())),flush=True)
