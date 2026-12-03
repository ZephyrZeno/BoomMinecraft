"""Thin presence-component driver; reuse admitted color COFF/PE implementation."""
import argparse
import json
from pathlib import Path
import sys
import traceback

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import vulkan_java_uniform_presence_source as S
import vulkan_java_color_build as E
# The two reused functions consume only S.EXPORTS/IMPORTS, normalized sections
# and the actual object/DLL. The original module/file is preserved and pinned.
E.S=S
C=E.C
SCHEMA='vulkan_java_uniform_presence_machine_plan_v1'


def read(value):return json.loads(C.checked(value).read_bytes())


def prepare(args):
    out=C.ignored(args.output);C.require(not out.exists(),'Fresh immutable presence component output')
    source_ref=C.artifact(args.source_verification);proof,_=S.validate(source_ref);tools=args.tools_dir.resolve(strict=True)
    inputs=dict(builder=C.artifact(__file__),shared_COFF_PE_engine=C.artifact(E.__file__),shared_engine_import_Source=C.artifact(ROOT/'scripts/vulkan_java_color_source.py'),common_builder=C.artifact(C.__file__),source_API=C.artifact(S.__file__),
        Source_verification=source_ref,contract=proof['contract'],ABI=proof['ABI'],actual_assembly=proof['assembly'],canonical_assembly=proof['canonical_assembly'],
        COFF_reader=C.artifact(C.COFF_READER),PE_reader=C.artifact(args.pe_reader),PE_base_reader=C.artifact(args.pe_base),
        assembler=C.artifact(tools/'ml64.exe'),linker=C.artifact(tools/'link.exe'),Python_interpreter=C.artifact(sys.executable),
        runtime_DLL=C.artifact(args.runtime_dir/'boom-runtime.dll'),runtime_import_library=C.artifact(args.runtime_dir/'boom-runtime.lib'),runtime_metadata=C.artifact(args.runtime_dir/'runtime.json'))
    inputs.update({'Source/'+str(i):value for i,value in enumerate(proof['inputs'])})
    inputs.update({'tool_DLL/'+file.name:C.artifact(file) for file in sorted(tools.glob('*.dll'))})
    meta=read(inputs['runtime_metadata'])
    C.require(meta['sha256']==inputs['runtime_DLL']['digest']['sha256']=='572f28fac6ccf9851eca128929698c8d60c55d8b102972041f7f89a8dba05a26' and
        inputs['runtime_import_library']['digest']['sha256']=='ed18922b208176db0ca95c8983338a3746c372d40b21b64bf42bf345cf57eb80','Exact actual ASM provider DLL and genuine import library')
    for name,sha in meta['sources'].items():
        value=C.artifact(ROOT/name);C.require(value['digest']['sha256']==sha,'Actual provider Source '+name);inputs['runtime_Source/'+name]=value
    _,engine=C.readers(inputs);C.require(set(S.IMPORTS)<=engine.PE(C.checked(inputs['runtime_DLL']).read_bytes()).exports.keys(),'All four real provider services exist')
    C.require(C.snapshot(inputs)==inputs,'Complete unchanged Source/runtime/tool closure')
    out.mkdir(parents=True)
    paths={key:str(out/name) for key,name in dict(actual_object='actual.obj',canonical_object='canonical.obj',DLL='vulkan-java-uniform-presence.dll',
        import_library='vulkan-java-uniform-presence.lib',export_object='vulkan-java-uniform-presence.exp',response='link.rsp',actual_log='actual-ml.log',canonical_log='canonical-ml.log',
        link_log='link.log',pair='machine-pair.json',link='component-link.json',physical='physical-checkpoint.json',receipt='verification.json',failure='first-failure.json').items()}
    response=['/NOLOGO','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/INCREMENTAL:NO','/OPT:NOICF','/DYNAMICBASE','/NXCOMPAT','/Brepro',
        '/OUT:"'+paths['DLL']+'"','/IMPLIB:"'+paths['import_library']+'"',*['/EXPORT:'+name for name in S.EXPORTS],
        '"'+paths['actual_object']+'"','"'+inputs['runtime_import_library']['path']+'"']
    with Path(paths['response']).open('x',encoding='utf8',newline='\n') as stream:stream.write('\n'.join(response)+'\n')
    inputs['response']=C.artifact(paths['response'])
    commands=[dict(stage=role+'_ML',argv=[inputs['assembler']['path'],'/nologo','/c','/Fo'+paths[role+'_object'],inputs[role+'_assembly']['path']],log=paths[role+'_log']) for role in ('actual','canonical')]
    commands.append(dict(stage='component_LINK',argv=[inputs['linker']['path'],'@'+paths['response']],log=paths['link_log']))
    C.require(C.snapshot(inputs)==inputs,'Exact unchanged component plan')
    return C.save(out/'plan.json',dict(schema=SCHEMA,prepared=True,output=str(out),inputs=inputs,output_paths=paths,commands=commands,
        planned_process_counts=dict(ML=2,LINK=1),inputs_before_after_equal=True,Native_executed=False,registry_thread_roots_or_GUI_admitted=False,full_game_ready=False))


def context(value):
    plan=read(value);inputs=plan['inputs'];out=C.ignored(plan['output']);p=plan['output_paths']
    C.require(plan['schema']==SCHEMA and plan['prepared'] and plan['planned_process_counts']==dict(ML=2,LINK=1) and
        C.checked(value).parent==out and C.checked(inputs['builder'])==Path(__file__).resolve() and C.snapshot(inputs)==inputs,'Immutable current component Source/tool/input plan')
    S.validate(inputs['Source_verification']);c,e=C.readers(inputs)
    expected=[dict(stage=role+'_ML',argv=[inputs['assembler']['path'],'/nologo','/c','/Fo'+p[role+'_object'],inputs[role+'_assembly']['path']],log=p[role+'_log']) for role in ('actual','canonical')]
    expected.append(dict(stage='component_LINK',argv=[inputs['linker']['path'],'@'+p['response']],log=p['link_log']))
    C.require(expected==plan['commands'] and all(C.ignored(path).parent==out for path in p.values()),'Only two exact MLs and one local component LINK')
    return plan,c,e


def materialize(plan,e,pair):
    proof=E.physical(plan,e,pair)
    # Role is a caller label; all physical bytes/relocation checks ran unchanged.
    proof['materialization']['role']='vulkan-java-uniform-presence'
    return proof


def execute(value,run_tools):
    plan,c,e=context(value);p=plan['output_paths'];out=Path(plan['output'])
    if not run_tools:
        original=C.artifact(p['receipt']);report=read(original)
        C.require(report['verified'] and report['plan']==value,'Exact completed original receipt')
        pair=E.pair(plan,c,e);physical=json.loads(json.dumps(materialize(plan,e,pair)))
        C.require(pair==read(report['object_pair'])['pair'] and physical==read(report['physical_checkpoint'])['physical'],'Read-only whole actual COFF/PE recheck')
        for item in report['artifacts'].values():C.checked(item)
        C.require(C.snapshot(plan['inputs'])==plan['inputs'] and C.artifact(p['receipt'])==original,'Original receipt and all inputs unchanged')
        return original
    C.require(not any(Path(p[key]).exists() for key in ('actual_object','canonical_object','DLL','receipt')),'Never rerun an attempted component pair/LINK')
    processes=[]
    try:
        for command in plan['commands'][:2]:
            processes.append(C.run(command,out,Path(plan['inputs']['assembler']['path']).parent));C.require(processes[-1]['exit_code']==0,'Natural ML failure retained')
        C.require(C.snapshot(plan['inputs'])==plan['inputs'],'Complete inputs unchanged after two MLs')
        pair=E.pair(plan,c,e);pair_ref=C.save(p['pair'],dict(verified=True,plan=value,pair=pair,processes=processes,inputs_before_after_equal=True))
        processes.append(C.run(plan['commands'][2],out,Path(plan['inputs']['linker']['path']).parent));C.require(processes[-1]['exit_code']==0,'Natural one LINK failure retained')
        link_ref=C.save(p['link'],dict(verified=True,plan=value,object_pair=pair_ref,DLL=C.artifact(p['DLL']),process=processes[-1],LINK_count=1))
        proof=materialize(plan,e,pair);pe_ref=C.save(p['physical'],dict(verified=True,plan=value,object_pair=pair_ref,physical=proof,inputs_before_after_equal=True))
        C.require(C.snapshot(plan['inputs'])==plan['inputs'],'Complete inputs unchanged after full COFF/PE materialization')
        artifacts={key:C.artifact(path) for key,path in p.items() if Path(path).is_file()}
        return C.save(p['receipt'],dict(schema='vulkan_java_uniform_presence_machine_verification_v1',verified=True,plan=value,source_verification=plan['inputs']['Source_verification'],
            object_pair=pair_ref,link_checkpoint=link_ref,physical_checkpoint=pe_ref,DLL=C.artifact(p['DLL']),runtime_DLL=plan['inputs']['runtime_DLL'],
            actual_object=pair['actual_object'],canonical_object=pair['canonical_object'],exports=list(S.EXPORTS),imports=list(S.IMPORTS),FRAME_count=1,
            complete_actual_canonical_COFF=True,actual_complete_object_materialized=True,ML=2,LINK=1,processes=processes,artifacts=artifacts,
            inputs=plan['inputs'],inputs_before_after_equal=True,Native_executed=False,registry_thread_roots_or_GUI_admitted=False,full_game_ready=False))
    except BaseException as error:
        if not Path(p['failure']).exists():C.save(p['failure'],dict(verified=False,plan=value,error=repr(error),traceback=traceback.format_exc(),processes=processes,Native_executed=False))
        raise


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);location=parser.add_mutually_exclusive_group(required=True)
    location.add_argument('--output',type=Path);location.add_argument('--plan',type=Path);parser.add_argument('--plan-sha256');parser.add_argument('--source-verification',type=Path)
    parser.add_argument('--tools-dir',type=Path,default=C.TOOLS);parser.add_argument('--runtime-dir',type=Path,default=E.RUNTIME)
    parser.add_argument('--pe-reader',type=Path,default=E.PE);parser.add_argument('--pe-base',type=Path,default=E.BASE)
    mode=parser.add_mutually_exclusive_group();mode.add_argument('--execute-root',action='store_true');mode.add_argument('--verify-existing',action='store_true');args=parser.parse_args()
    if args.output:
        C.require(args.source_verification and not args.verify_existing,'Source authority and fresh output required');value=prepare(args)
    else:
        value=C.artifact(args.plan);C.require(args.plan_sha256 and value['digest']['sha256']==args.plan_sha256,'Exact pinned existing plan')
    result=execute(value,args.execute_root) if args.execute_root or args.verify_existing else value
    print(json.dumps(dict(result=result,ML_LINK_executed=args.execute_root,Native_executed=False,full_game_ready=False)),flush=True)
