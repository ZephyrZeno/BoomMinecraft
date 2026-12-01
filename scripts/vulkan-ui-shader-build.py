"""Root-invoked automatic original-UI Source -> paired SPIR-V build CLI.

--prepare-only projects/checks all original inputs and writes complete compiler
plans but executes no tool. Normal execution compiles14 stages twice with real
glslang SPIRV-Tools validation, then closes all reflected source interfaces.
No native game, Vulkan pipeline, UI draw, ML or LINK is performed here.
"""
from pathlib import Path
import argparse
import importlib.util
import json
import subprocess
import sys
import time
import traceback

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ROOT=next(p for p in (HERE,*HERE.parents) if (p/'scripts/verify-translation-ir.py').exists())
def module(name,filename):
    p=(HERE/filename) if (HERE/filename).exists() else ROOT/'scripts'/filename
    spec=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
S=module('UI_build_original_Source','vulkan-ui-shader-source.py')
F=module('UI_build_SPIRV_interfaces','vulkan-ui-shader-interface.py')

def source_inputs(source_verification):
    proof=S.unique_json(Path(source_verification).read_bytes())
    S.check(proof['verified'] and proof['source_only'] and proof['profile']==S.PROFILE and proof['programs']==list(S.PROGRAMS),'exact seven-program original Source authority')
    for r in proof['inputs']:S.checked(r)
    model=S.unique_json(S.checked(proof['source_model']).read_bytes())
    resources,classes,context,direct=S.load_inputs(proof['inputs'][0]['path'],proof['inputs'][1]['path'])
    replay=S.project(resources,classes,context,resource_epoch=model['resource_pack_epoch'],transform_chain=model['transform_chain'])
    S.check(model==replay,'complete original Source replay equality; no caller-edited generated model')
    expected={(p,s) for p in S.PROGRAMS for s in ('vertex','fragment')}
    S.check(len(proof['units'])==14 and {(r['program'],r['stage']) for r in proof['units']}==expected,'exact all14 Source units')
    for row in proof['units']:
        S.check(S.checked(row['source']).read_text()==model['programs'][row['program']]['stages'][row['stage']]['source'],'whole emitted source equality')
    return proof,model,direct

def execute(command,log):
    with Path(log).open('xb') as f:
        result=subprocess.run([str(a) for a in command],stdout=f,stderr=subprocess.STDOUT,timeout=30,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    S.check(result.returncode==0,'shader tool failed; preserve '+str(log))

def build(output,compiler,source_verification=None,client_lock=None,source_subset=None,validator=None,prepare_only=False,resource_epoch='original-pack'):
    out=Path(output).resolve();compiler=Path(compiler).resolve();validator=Path(validator).resolve() if validator else None
    S.check(any(out.is_relative_to(ROOT/n) for n in ('.boom','target','dist')) and not out.exists(),'fresh ignored project shader build output')
    S.check(compiler.is_file() and (validator is None or validator.is_file()),'explicit installed compiler/validator paths')
    S.check(bool(source_verification)!=(client_lock is not None and source_subset is not None),'provide Source proof OR complete original source inputs')
    out.mkdir(parents=True);started=time.monotonic()
    try:
        if source_verification is None:
            projected=S.build_source(out/'source',client_lock,source_subset,resource_epoch=resource_epoch);source_verification=projected['verification']['path']
        proof,model,direct=source_inputs(source_verification)
        inputs=[S.artifact(p) for p in (__file__,S.__file__,F.__file__,source_verification,compiler)]
        if validator:inputs.append(S.artifact(validator))
        inputs += proof['inputs']+[proof['source_model']]+[u['source'] for u in proof['units']]
        rows=[];plans=[]
        for name in S.PROGRAMS:
            p=model['programs'][name]
            for stage,ext in (('vertex','vert'),('fragment','frag')):
                pair=[]
                for mode in ('actual','canonical'):
                    d=out/(mode+'-'+name+'-'+stage);d.mkdir();glsl=d/(name+'.'+ext);spv=d/'shader.spv'
                    source=S.save(glsl,p['stages'][stage]['source'])
                    cmd=[str(compiler),'-V','--target-env','vulkan1.2','--spirv-val','-S',ext,'-e','main','-o',str(spv),str(glsl)]
                    plan=dict(program=name,stage=stage,mode=mode,source=source,SPIRV_output=str(spv),compiler_command=cmd)
                    if validator:plan['validator_command']=[str(validator),'--target-env','vulkan1.2',str(spv)]
                    S.save(d/'command.json',plan);plans.append(plan)
                    if not prepare_only:
                        execute(cmd,d/'compiler.log');raw=spv.read_bytes();reflection=F.reflect_spirv(raw,stage,p)
                        if validator:execute(plan['validator_command'],d/'validator.log')
                        pair.append(dict(source=source,SPIRV=S.artifact(spv),reflection=reflection))
                if not prepare_only:
                    S.check(S.checked(pair[0]['SPIRV']).read_bytes()==S.checked(pair[1]['SPIRV']).read_bytes() and pair[0]['reflection']==pair[1]['reflection'],'complete actual/canonical original UI module equality')
                    rows.append(dict(program=name,stage=stage,source=pair[0]['source'],SPIRV=pair[0]['SPIRV'],canonical_SPIRV=pair[1]['SPIRV'],reflection=pair[0]['reflection'],
                        integrated_glslang_SPIRV_Tools_validation=True,independent_SPIRV_validation=bool(validator)))
        for r in inputs:S.checked(r)
        cache_key=S.canonical(dict(Source_cache_key=model['cache_key'],compiler=S.artifact(compiler),validator=S.artifact(validator) if validator else None,
            builder=S.artifact(__file__),reflection_API=S.artifact(F.__file__),target_env='vulkan1.2',flags=['-V','--spirv-val','-e','main'],
            original_source_all_functions_preserved=True))
        if prepare_only:
            result=S.save(out/'build-plan.json',dict(verified=True,source_only=True,profile=S.PROFILE,source_verification=S.artifact(source_verification),source_model=proof['source_model'],
                programs=list(S.PROGRAMS),plans=plans,inputs=inputs,inputs_before_after_equal=True,cache_key=cache_key,planned_compile_invocations=28,
                compiler_executed=False,SPIRV_validated=False,original_Java_adapter=False,Vulkan_draw_executed=False,full_game_ready=False))
        else:
            result=S.save(out/'manifest.json',dict(verified=True,schema='vulkan_original_seven_UI_shader_build_v1',profile=S.PROFILE,source_verification=S.artifact(source_verification),
                source_model=proof['source_model'],units=rows,inputs=inputs,inputs_before_after_equal=True,cache_key=cache_key,complete_actual_canonical_SPIRV_equal=True,
                all14_stage_interfaces_closed=True,main_and_all_include_function_tokens_preserved=True,compiler_invocations=28,validator_invocations=28 if validator else 0,
                integrated_glslang_SPIRV_Tools_validation=True,independent_SPIRV_validation=bool(validator),elapsed_seconds=time.monotonic()-started,
                GLSL_compiler_not_game_runtime=True,one_command_source_and_compiler_workflow=True,startup_automatic_integration=False,
                Vulkan_pipeline_or_draw_executed=False,original_Java_adapter=False,original_GUI_equivalence=False,full_game_ready=False))
        return result
    except BaseException as e:
        S.save(out/'first-failure.json',dict(error=repr(e),traceback=traceback.format_exc(),source_verification=str(source_verification),compiler=S.artifact(compiler),
            production_native_or_GPU_executed=False))
        raise

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('output','compiler'):p.add_argument('--'+n,type=Path,required=True)
    for n in ('source-verification','client-lock','source-subset','validator'):p.add_argument('--'+n,type=Path)
    p.add_argument('--resource-epoch',default='original-pack');p.add_argument('--prepare-only',action='store_true')
    print(json.dumps(build(**vars(p.parse_args()))))
