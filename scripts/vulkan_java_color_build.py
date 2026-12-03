"""Plan/build one paired ASM color-reader DLL; default executes no tools."""
import argparse
import json
from pathlib import Path
import struct
import sys
import traceback

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
import vulkan_java_color_source as S
C=S.module('vulkan_color_common_component_builder',ROOT/'scripts/class-loading-build.py')
RUNTIME=ROOT/'.boom/assembly-runtime-v143-combined-wait-ufl2-393131824107437a95fcc7033259579c'
PE=ROOT/'.boom/post-hidden-normal-actual-graph-review-v663-a/pe-evidence-e.py'
BASE=ROOT/'.boom/provider-lambda-actual-graph-v660-a/admit.py'
SCHEMA='vulkan_java_color_machine_plan_v1'


def read(value):return json.loads(C.checked(value).read_bytes())


def prepare(args):
    out=C.ignored(args.output);C.require(not out.exists(),'Fresh immutable color component output')
    source_ref=C.artifact(args.source_verification);proof,_=S.validate(source_ref)
    tools=args.tools_dir.resolve(strict=True)
    inputs=dict(builder=C.artifact(__file__),common_builder=C.artifact(C.__file__),source_API=C.artifact(S.__file__),
        Source_verification=source_ref,contract=proof['contract'],ABI=proof['ABI'],actual_assembly=proof['assembly'],canonical_assembly=proof['canonical_assembly'],
        COFF_reader=C.artifact(C.COFF_READER),PE_reader=C.artifact(args.pe_reader),PE_base_reader=C.artifact(args.pe_base),
        assembler=C.artifact(tools/'ml64.exe'),linker=C.artifact(tools/'link.exe'),Python_interpreter=C.artifact(sys.executable),
        runtime_DLL=C.artifact(args.runtime_dir/'boom-runtime.dll'),runtime_import_library=C.artifact(args.runtime_dir/'boom-runtime.lib'),
        runtime_metadata=C.artifact(args.runtime_dir/'runtime.json'),Native_test=C.artifact(ROOT/'tests/vulkan_java_color_native.py'),
        Source_test=C.artifact(ROOT/'tests/vulkan_java_color_source.py'))
    inputs.update({'Source/'+str(i):value for i,value in enumerate(proof['inputs'])})
    for file in sorted(tools.glob('*.dll')):inputs['tool_DLL/'+file.name]=C.artifact(file)
    meta=read(inputs['runtime_metadata'])
    C.require(meta['sha256']==inputs['runtime_DLL']['digest']['sha256']=='572f28fac6ccf9851eca128929698c8d60c55d8b102972041f7f89a8dba05a26' and
        inputs['runtime_import_library']['digest']['sha256']=='ed18922b208176db0ca95c8983338a3746c372d40b21b64bf42bf345cf57eb80', 'Exact admitted actual ASM runtime and its real import library')
    for path,sha in meta['sources'].items():
        value=C.artifact(ROOT/path);C.require(value['digest']['sha256']==sha,'Actual runtime Source '+path);inputs['runtime_Source/'+path]=value
    _,e=C.readers(inputs);runtime=e.PE(C.checked(inputs['runtime_DLL']).read_bytes())
    C.require(set(S.IMPORTS)<=runtime.exports.keys(),'All four reader services are real actual-runtime exports')
    C.require(C.snapshot(inputs)==inputs,'All Source/runtime/tool inputs closed before preparation')
    out.mkdir(parents=True)
    paths={key:str(out/name) for key,name in dict(actual_object='actual.obj',canonical_object='canonical.obj',DLL='vulkan-java-color.dll',
        import_library='vulkan-java-color.lib',export_object='vulkan-java-color.exp',link_response='link.rsp',actual_log='actual-ml.log',
        canonical_log='canonical-ml.log',LINK_log='link.log',pair='machine-pair.json',link='component-link.json',physical='physical-checkpoint.json',
        receipt='verification.json',failure='first-failure.json').items()}
    response=['/NOLOGO','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/INCREMENTAL:NO','/OPT:NOICF','/DYNAMICBASE','/NXCOMPAT','/Brepro',
        '/OUT:"'+paths['DLL']+'"','/IMPLIB:"'+paths['import_library']+'"',*['/EXPORT:'+name for name in S.EXPORTS],
        '"'+paths['actual_object']+'"','"'+inputs['runtime_import_library']['path']+'"']
    with Path(paths['link_response']).open('x',encoding='utf8',newline='\n') as stream:stream.write('\n'.join(response)+'\n')
    inputs['link_response']=C.artifact(paths['link_response'])
    commands=[dict(stage=role+'_ML',argv=[inputs['assembler']['path'],'/nologo','/c','/Fo'+paths[role+'_object'],inputs[role+'_assembly']['path']],log=paths[role+'_log']) for role in ('actual','canonical')]
    commands.append(dict(stage='component_LINK',argv=[inputs['linker']['path'],'@'+paths['link_response']],log=paths['LINK_log']))
    C.require(C.snapshot(inputs)==inputs,'Complete unchanged color build plan')
    return C.save(out/'plan.json',dict(schema=SCHEMA,prepared=True,output=str(out),inputs=inputs,output_paths=paths,commands=commands,
        planned_process_counts=dict(ML=2,LINK=1),inputs_before_after_equal=True,Native_executed=False,getter_or_render_thread_admitted=False,full_game_ready=False))


def context(plan_ref):
    plan=read(plan_ref);inputs=plan['inputs'];p=plan['output_paths'];out=C.ignored(plan['output'])
    C.require(plan['schema']==SCHEMA and plan['prepared'] and plan['planned_process_counts']==dict(ML=2,LINK=1) and
        C.checked(plan_ref).parent==out and C.checked(inputs['builder'])==Path(__file__).resolve() and C.snapshot(inputs)==inputs,'Immutable exact color Source/tool/plan closure')
    S.validate(inputs['Source_verification'])
    c,e=C.readers(inputs)
    expected=[dict(stage=role+'_ML',argv=[inputs['assembler']['path'],'/nologo','/c','/Fo'+p[role+'_object'],inputs[role+'_assembly']['path']],log=p[role+'_log']) for role in ('actual','canonical')]
    expected.append(dict(stage='component_LINK',argv=[inputs['linker']['path'],'@'+p['link_response']],log=p['LINK_log']))
    C.require(plan['commands']==expected and all(C.ignored(path).parent==out for path in p.values()),'Only the planned pair and one LINK can run')
    return plan,c,e


def pair(plan,c,e):
    p=plan['output_paths'];a=c.normalized_coff(p['actual_object']);b=c.normalized_coff(p['canonical_object'])
    symbols=[]
    for role in ('actual','canonical'):
        obj=e.COFF(p[role+'_object'])
        try:symbols.append(dict(exports=sorted(obj.public),imports=sorted({row[0] for row in obj.symbols.values() if row[2]==0 and row[4]==2})))
        finally:obj.close()
    C.require(a==b and symbols[0]==symbols[1] and symbols[0]==dict(exports=sorted(S.EXPORTS),imports=list(S.IMPORTS)) and
        a['sections']['.pdata']['size']==12 and a['sections']['.pdata']['relocations']==3,'Entire nondebug COFF bytes/flags/full symbols/auxiliary/typedrelocs/unwind and exact public scope')
    return dict(verified=True,actual_object=C.artifact(p['actual_object']),canonical_object=C.artifact(p['canonical_object']),
        normalized=a,symbols=symbols,FRAME_count=1,whole_nondebug_COFF_equal=True)


def physical(plan,e,machine):
    p=plan['output_paths'];raw=Path(p['DLL']).read_bytes();image=e.PE(raw)
    C.require(set(image.exports)==set(S.EXPORTS) and set(image.iats)==set(S.IMPORTS) and len(image.frames)==1,'Actual DLL exact three exports/four named imports/one FRAME')
    def string(rva):
        at=image.offset(rva);end=raw.find(b'\0',at,at+512);C.require(end>=at,'Bounded actual import name');return raw[at:end].decode('ascii')
    directory,size=image.directories[1];rows=[];terminated=False
    for at in range(directory,directory+size-19,20):
        lookup,stamp,forwarder,name,first=struct.unpack('<5I',image.at(at,20))
        if not any((lookup,stamp,forwarder,name,first)):terminated=True;break
        C.require(string(name).casefold()=='boom-runtime.dll','Only exact actual ASM runtime provider')
        for index in range(6):
            value=struct.unpack('<Q',image.at((lookup or first)+index*8,8))[0]
            if not value:break
            C.require(index<4 and not value>>63,'No ordinal or extra import')
            symbol=string(value+2);C.require(symbol in S.IMPORTS and image.iats[symbol]==first+index*8,'Exact actual IAT named target')
            rows.append(dict(DLL='boom-runtime.dll',symbol=symbol,IAT_RVA=first+index*8))
    C.require(terminated and len(rows)==4 and {row['symbol'] for row in rows}==set(S.IMPORTS),'Complete terminated four-import table')
    known,pending={},[];proof=e.materialize(image,p['actual_object'],'vulkan-java-color',known,pending)
    C.require(proof['verified'] and not pending and proof['runtime_function_count']==1 and
        proof['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized'],'Actual complete single COFF object materialized in the actual DLL')
    permissions=[]
    for name,base in proof['section_bases'].items():
        source=machine['normalized']['sections'][name]
        if source['size']:
            area=image.virtual_section(base,source['size'])
            C.require(all(bool(source['flags']&bit)==bool(area['flags']&bit) for bit in (0x20000000,0x40000000,0x80000000)),'Actual complete section R/W/X permissions')
            permissions.append(dict(section=name,RVA=base,bytes=source['size'],flags=area['flags']))
    pdata,n=image.directories[3];area=image.virtual_section(pdata,n)
    C.require(n==12 and image.at(pdata,n)==struct.pack('<3I',*image.frames[0]) and
        set(map(tuple,proof['runtime_functions']))==set(image.frames) and
        all(bool(machine['normalized']['sections']['.pdata']['flags']&bit)==bool(area['flags']&bit) for bit in (0x20000000,0x40000000,0x80000000)) and
        not any(row['flags']&0x20000000 and row['flags']&0x80000000 for row in image.sections),'Complete12B typed exception table, all frames, exact permissions and no WX')
    return dict(verified=True,DLL=C.artifact(p['DLL']),materialization=proof,section_permissions=permissions,
        complete_pdata=dict(RVA=pdata,bytes=n,flags=area['flags']),complete_imports=rows,actual_exports=image.exports,actual_IAT=image.iats,actual_frames=image.frames)


def execute_or_verify(plan_ref,execute):
    plan,c,e=context(plan_ref);p=plan['output_paths'];out=Path(plan['output'])
    if not execute:
        original=C.artifact(p['receipt']);report=read(original)
        C.require(report['verified'] and report['plan']==plan_ref and report['inputs_before_after_equal'],'Completed original color receipt')
        machine=pair(plan,c,e);current=json.loads(json.dumps(physical(plan,e,machine)))
        C.require(machine==read(report['object_pair'])['pair'] and current==read(report['physical_checkpoint'])['physical'],'Read-only complete COFF/actualPE replay')
        for value in report['artifacts'].values():C.checked(value)
        C.require(C.snapshot(plan['inputs'])==plan['inputs'] and C.artifact(p['receipt'])==original,'Read-only verification preserves original inputs/receipt')
        return original
    C.require(not any(Path(p[key]).exists() for key in ('actual_object','canonical_object','DLL','receipt')),'Never rerun an attempted color pair/LINK')
    processes=[]
    try:
        for command in plan['commands'][:2]:
            processes.append(C.run(command,out,Path(plan['inputs']['assembler']['path']).parent));C.require(processes[-1]['exit_code']==0,'Natural ML failure preserved')
        C.require(C.snapshot(plan['inputs'])==plan['inputs'],'Inputs unchanged after actual twoML')
        machine=pair(plan,c,e);pair_ref=C.save(p['pair'],dict(verified=True,plan=plan_ref,pair=machine,processes=processes,inputs_before_after_equal=True))
        processes.append(C.run(plan['commands'][2],out,Path(plan['inputs']['linker']['path']).parent));C.require(processes[-1]['exit_code']==0,'Natural unique LINK failure preserved')
        link_ref=C.save(p['link'],dict(verified=True,plan=plan_ref,object_pair=pair_ref,DLL=C.artifact(p['DLL']),process=processes[-1],LINK_count=1))
        proof=physical(plan,e,machine);pe_ref=C.save(p['physical'],dict(verified=True,plan=plan_ref,object_pair=pair_ref,physical=proof,inputs_before_after_equal=True))
        C.require(C.snapshot(plan['inputs'])==plan['inputs'],'All Source/runtime/tools unchanged after complete actual PE verification')
        artifacts={name:C.artifact(path) for name,path in p.items() if Path(path).is_file()}
        return C.save(p['receipt'],dict(schema='vulkan_java_color_machine_verification_v1',verified=True,plan=plan_ref,source_verification=plan['inputs']['Source_verification'],
            object_pair=pair_ref,link_checkpoint=link_ref,physical_checkpoint=pe_ref,DLL=C.artifact(p['DLL']),runtime_DLL=plan['inputs']['runtime_DLL'],
            actual_object=machine['actual_object'],canonical_object=machine['canonical_object'],exports=list(S.EXPORTS),imports=list(S.IMPORTS),FRAME_count=1,
            complete_actual_canonical_COFF=True,actual_complete_object_materialized=True,processes=processes,ML=2,LINK=1,
            artifacts=artifacts,inputs=plan['inputs'],inputs_before_after_equal=True,Native_executed=False,getter_or_render_thread_admitted=False,full_game_ready=False))
    except BaseException as error:
        if not Path(p['failure']).exists():C.save(p['failure'],dict(verified=False,plan=plan_ref,error=repr(error),traceback=traceback.format_exc(),processes=processes,
            existing_artifacts={name:C.artifact(path) for name,path in p.items() if Path(path).is_file()},Native_executed=False))
        raise


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);location=parser.add_mutually_exclusive_group(required=True)
    location.add_argument('--output',type=Path);location.add_argument('--plan',type=Path);parser.add_argument('--plan-sha256')
    parser.add_argument('--source-verification',type=Path);parser.add_argument('--tools-dir',type=Path,default=C.TOOLS)
    parser.add_argument('--runtime-dir',type=Path,default=RUNTIME);parser.add_argument('--pe-reader',type=Path,default=PE);parser.add_argument('--pe-base',type=Path,default=BASE)
    mode=parser.add_mutually_exclusive_group();mode.add_argument('--execute-root',action='store_true');mode.add_argument('--verify-existing',action='store_true')
    args=parser.parse_args()
    if args.output:
        C.require(args.source_verification and not args.verify_existing,'Source authority and fresh output for preparation');value=prepare(args)
    else:
        C.require(args.plan_sha256,'Existing plan requires its exact SHA256');value=C.artifact(args.plan)
        C.require(value['digest']['sha256']==args.plan_sha256,'Exact frozen color plan')
    result=execute_or_verify(value,args.execute_root) if args.execute_root or args.verify_existing else value
    print(json.dumps(dict(result=result,ML_LINK_executed=args.execute_root,Native_executed=False,full_game_ready=False)),flush=True)
