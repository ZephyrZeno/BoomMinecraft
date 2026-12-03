"""Thin identity component driver; reuse the complete color COFF/actual-PE engine."""
import argparse
import json
from pathlib import Path
import sys
import traceback

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import vulkan_java_render_thread_source as S
import vulkan_java_color_build as E
E.S=S
C=E.C
SCHEMA='vulkan_java_render_thread_machine_plan_v1'


def read(ref):return json.loads(C.checked(ref).read_bytes())


def prepare(a):
    out=C.ignored(a.output);C.require(not out.exists(),'Fresh immutable identity component output')
    source=C.artifact(a.source_verification);proof,_=S.validate(source);tools=a.tools_dir.resolve(strict=True)
    inputs=dict(builder=C.artifact(__file__),common_builder=C.artifact(C.__file__),shared_COFF_PE_engine=C.artifact(E.__file__),
        shared_engine_import_Source=C.artifact(ROOT/'scripts/vulkan_java_color_source.py'),source_API=C.artifact(S.__file__),
        Source_verification=source,contract=proof['contract'],ABI=proof['ABI'],actual_assembly=proof['assembly'],canonical_assembly=proof['canonical_assembly'],
        COFF_reader=C.artifact(C.COFF_READER),PE_reader=C.artifact(a.pe_reader),PE_base_reader=C.artifact(a.pe_base),
        assembler=C.artifact(tools/'ml64.exe'),linker=C.artifact(tools/'link.exe'),Python_interpreter=C.artifact(sys.executable),
        runtime_DLL=C.artifact(a.runtime_dir/'boom-runtime.dll'),runtime_import_library=C.artifact(a.runtime_dir/'boom-runtime.lib'),runtime_metadata=C.artifact(a.runtime_dir/'runtime.json'),
        Native_test=C.artifact(ROOT/'tests/vulkan_java_render_thread_native.py'),Source_test=C.artifact(ROOT/'tests/vulkan_java_render_thread_source.py'))
    inputs.update({'Source/'+str(i):ref for i,ref in enumerate(proof['inputs'])})
    inputs.update({'tool_DLL/'+file.name:C.artifact(file) for file in sorted(tools.glob('*.dll'))})
    meta=read(inputs['runtime_metadata'])
    C.require(meta['sha256']==inputs['runtime_DLL']['digest']['sha256']=='572f28fac6ccf9851eca128929698c8d60c55d8b102972041f7f89a8dba05a26' and
        inputs['runtime_import_library']['digest']['sha256']=='ed18922b208176db0ca95c8983338a3746c372d40b21b64bf42bf345cf57eb80','Exact real ASM runtime provider/import library')
    for path,sha in meta['sources'].items():
        ref=C.artifact(ROOT/path);C.require(ref['digest']['sha256']==sha,'Actual provider Source '+path);inputs['runtime_Source/'+path]=ref
    _,engine=C.readers(inputs);C.require(set(S.IMPORTS)<=engine.PE(C.checked(inputs['runtime_DLL']).read_bytes()).exports.keys(),'Real heap/type/FLS services exported')
    C.require(C.snapshot(inputs)==inputs,'Complete unchanged source/runtime/tool closure')
    out.mkdir(parents=True)
    p={key:str(out/name) for key,name in dict(actual_object='actual.obj',canonical_object='canonical.obj',DLL='vulkan-java-render-thread.dll',
        import_library='vulkan-java-render-thread.lib',export_object='vulkan-java-render-thread.exp',response='link.rsp',actual_log='actual-ml.log',canonical_log='canonical-ml.log',
        link_log='link.log',pair='machine-pair.json',link='component-link.json',physical='physical-checkpoint.json',receipt='verification.json',failure='first-failure.json').items()}
    rsp=['/NOLOGO','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/INCREMENTAL:NO','/OPT:NOICF','/DYNAMICBASE','/NXCOMPAT','/Brepro',
        '/OUT:"'+p['DLL']+'"','/IMPLIB:"'+p['import_library']+'"',*['/EXPORT:'+x for x in S.EXPORTS],'"'+p['actual_object']+'"','"'+inputs['runtime_import_library']['path']+'"']
    with Path(p['response']).open('x',encoding='utf8',newline='\n') as stream:stream.write('\n'.join(rsp)+'\n')
    inputs['response']=C.artifact(p['response'])
    commands=[dict(stage=role+'_ML',argv=[inputs['assembler']['path'],'/nologo','/c','/Fo'+p[role+'_object'],inputs[role+'_assembly']['path']],log=p[role+'_log']) for role in ('actual','canonical')]
    commands.append(dict(stage='component_LINK',argv=[inputs['linker']['path'],'@'+p['response']],log=p['link_log']))
    C.require(C.snapshot(inputs)==inputs,'All immutable plan inputs remain equal')
    return C.save(out/'plan.json',dict(schema=SCHEMA,prepared=True,output=str(out),inputs=inputs,output_paths=p,commands=commands,
        planned_process_counts=dict(ML=2,LINK=1),inputs_before_after_equal=True,Native_executed=False,production_client_binding_admitted=False,full_game_ready=False))


def context(ref):
    plan=read(ref);inputs=plan['inputs'];p=plan['output_paths'];out=C.ignored(plan['output'])
    C.require(plan['schema']==SCHEMA and plan['prepared'] and plan['planned_process_counts']==dict(ML=2,LINK=1) and
        C.checked(ref).parent==out and C.checked(inputs['builder'])==Path(__file__).resolve() and C.snapshot(inputs)==inputs,'Exact current immutable component plan')
    S.validate(inputs['Source_verification'])
    expected=[dict(stage=role+'_ML',argv=[inputs['assembler']['path'],'/nologo','/c','/Fo'+p[role+'_object'],inputs[role+'_assembly']['path']],log=p[role+'_log']) for role in ('actual','canonical')]
    expected.append(dict(stage='component_LINK',argv=[inputs['linker']['path'],'@'+p['response']],log=p['link_log']))
    C.require(expected==plan['commands'] and all(C.ignored(path).parent==out for path in p.values()),'Only two actual MLs and one local component LINK')
    return plan,*C.readers(inputs)


def physical(plan,e,pair):
    proof=E.physical(plan,e,pair);proof['materialization']['role']='vulkan-java-render-thread-identity';return proof


def execute(ref,run_tools):
    plan,c,e=context(ref);p=plan['output_paths'];out=Path(plan['output'])
    if not run_tools:
        original=C.artifact(p['receipt']);report=read(original)
        C.require(report['verified'] and report['plan']==ref,'Exact original completed receipt')
        pair=E.pair(plan,c,e);image=json.loads(json.dumps(physical(plan,e,pair)))
        C.require(pair==read(report['object_pair'])['pair'] and image==read(report['physical_checkpoint'])['physical'],'Read-only entire COFF and actual PE verification')
        for item in report['artifacts'].values():C.checked(item)
        C.require(C.snapshot(plan['inputs'])==plan['inputs'] and C.artifact(p['receipt'])==original,'Inputs/original receipt unchanged')
        return original
    C.require(not any(Path(p[k]).exists() for k in ('actual_object','canonical_object','DLL','receipt')),'Never repeat an attempted machine cohort')
    processes=[]
    try:
        for command in plan['commands'][:2]:
            processes.append(C.run(command,out,Path(plan['inputs']['assembler']['path']).parent));C.require(processes[-1]['exit_code']==0,'Natural ML failure retained')
        C.require(C.snapshot(plan['inputs'])==plan['inputs'],'Inputs unchanged after actual pair')
        pair=E.pair(plan,c,e);pr=C.save(p['pair'],dict(verified=True,plan=ref,pair=pair,processes=processes,inputs_before_after_equal=True))
        processes.append(C.run(plan['commands'][2],out,Path(plan['inputs']['linker']['path']).parent));C.require(processes[-1]['exit_code']==0,'Natural unique LINK failure retained')
        lr=C.save(p['link'],dict(verified=True,plan=ref,object_pair=pr,DLL=C.artifact(p['DLL']),process=processes[-1],LINK_count=1))
        image=physical(plan,e,pair);ir=C.save(p['physical'],dict(verified=True,plan=ref,object_pair=pr,physical=image,inputs_before_after_equal=True))
        C.require(C.snapshot(plan['inputs'])==plan['inputs'],'All inputs equal after complete actual COFF/PE proof')
        artifacts={key:C.artifact(path) for key,path in p.items() if Path(path).is_file()}
        return C.save(p['receipt'],dict(schema='vulkan_java_render_thread_machine_verification_v1',verified=True,plan=ref,source_verification=plan['inputs']['Source_verification'],
            object_pair=pr,link_checkpoint=lr,physical_checkpoint=ir,DLL=C.artifact(p['DLL']),runtime_DLL=plan['inputs']['runtime_DLL'],actual_object=pair['actual_object'],canonical_object=pair['canonical_object'],
            exports=list(S.EXPORTS),imports=list(S.IMPORTS),FRAME_count=1,complete_actual_canonical_COFF=True,actual_complete_object_materialized=True,
            ML=2,LINK=1,processes=processes,artifacts=artifacts,inputs=plan['inputs'],inputs_before_after_equal=True,Native_executed=False,production_client_binding_admitted=False,full_game_ready=False))
    except BaseException as error:
        if not Path(p['failure']).exists():C.save(p['failure'],dict(verified=False,plan=ref,error=repr(error),traceback=traceback.format_exc(),processes=processes,Native_executed=False))
        raise


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);loc=p.add_mutually_exclusive_group(required=True)
    loc.add_argument('--output',type=Path);loc.add_argument('--plan',type=Path);p.add_argument('--plan-sha256');p.add_argument('--source-verification',type=Path)
    p.add_argument('--tools-dir',type=Path,default=C.TOOLS);p.add_argument('--runtime-dir',type=Path,default=E.RUNTIME);p.add_argument('--pe-reader',type=Path,default=E.PE);p.add_argument('--pe-base',type=Path,default=E.BASE)
    mode=p.add_mutually_exclusive_group();mode.add_argument('--execute-root',action='store_true');mode.add_argument('--verify-existing',action='store_true');a=p.parse_args()
    if a.output:
        C.require(a.source_verification and not a.verify_existing,'Completed Source and fresh output required');ref=prepare(a)
    else:
        ref=C.artifact(a.plan);C.require(a.plan_sha256 and ref['digest']['sha256']==a.plan_sha256,'Exact existing plan SHA256')
    print(json.dumps(dict(result=execute(ref,a.execute_root) if a.execute_root or a.verify_existing else ref,ML_LINK_executed=a.execute_root,Native_executed=False,full_game_ready=False)),flush=True)
