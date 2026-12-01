"""Pure Source regression checks for all seven original1.21.1 UI programs.

Optional --build-manifest checks Root's real paired SPIR-V and mutated copies.
It never compiles a shader, builds/runs native code or accesses a live window.
"""
from pathlib import Path
import argparse
import copy
import importlib.util
import json
import struct
import sys
from uuid import uuid4

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ROOT=next(p for p in (HERE,*HERE.parents) if (p/'scripts/verify-translation-ir.py').exists())
def module(name,filename):
    p=HERE/filename if (HERE/filename).exists() else ROOT/'scripts'/filename
    s=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
S=module('UI_Source_tests','vulkan-ui-shader-source.py')
B=module('UI_Source_build_inputs_tests','vulkan-ui-shader-build.py')
F=module('UI_Source_SPIRV_tests','vulkan-ui-shader-interface.py')

def check(v,m):
    if not v:raise AssertionError(m)
def rejects(fn,message):
    try:fn()
    except ValueError:return
    raise AssertionError('negative Source admission accepted: '+message)

def source_tests(proof,model,work):
    cases=[]
    def add(n):cases.append(n)
    resources,classes,context,_=S.load_inputs(proof['inputs'][0]['path'],proof['inputs'][1]['path'])
    old_resources=copy.deepcopy(resources);old_classes=copy.deepcopy(classes);old_context=copy.deepcopy(context)
    check(S.project(resources,classes,context)==model,'complete deterministic Source replay')
    check(resources==old_resources and classes==old_classes and context==old_context,'pure Source inputs unchanged')
    check(tuple(model['programs'])==S.PROGRAMS and len(proof['units'])==14,'all seven real original programs,14 stages')
    check(model['source_only'] and not model['compiler_executed'] and not model['Vulkan_draw_executed'] and not model['original_Java_adapter'] and not model['full_game_ready'],'Source scope cannot become runtime/pipeline/game proof')
    add('all-seven-original-programs-and14-stages-pure-replay-no-runtime-claims')
    expected_stride={'rendertype_gui':16,'rendertype_gui_overlay':16,'position':12,'position_color':16,'position_tex':20,'position_tex_color':24,'rendertype_text':28}
    for n,p in model['programs'].items():
        check(p['vertex_format']['stride']==expected_stride[n],'original bytecode-derived vertex stride')
        check(p['vertex_format']['preload']['helper']['owner']=='ges' and p['vertex_format']['preload']['helper_PC']>0,'actual original preload invocation PC')
        attrs=p['vertex_format']['attributes']
        for a in attrs:
            if a['attribute']=='Color':check(a['Vulkan_format']=='VK_FORMAT_R8G8B8A8_UNORM' and a['normalized'],'actual COLOR callback normalization')
            if a['attribute']=='UV2':check(a['Vulkan_format']=='VK_FORMAT_R16G16_SINT' and a['glsl_type']=='ivec2','actual signed integer UV2 source')
        for stage,st in p['stages'].items():
            check(S.generated_functions(st['source'])==st['functions'],'all main/helper functions preserved as actual generated tokens')
            check(st['complete_expanded_source_inverse'] and st['complete_function_tokens_preserved'],'source inverse/preservation per stage')
            restored=st['source']
            for e in reversed(st['source_inverse']):
                check(restored[e['after_start']:e['after_end']]==e['after'],'inverse source span identity')
                restored=restored[:e['after_start']]+e['before']+restored[e['after_end']:]
            check(restored==st['expanded_original'],'complete14 original expanded-source inverses')
    add('preload-Class-Code-PC-and-original-vertex-layout-normalized-integer-paths')
    add('all14-actual-generated-main-helper-token-and-whole-expanded-source-inverses')
    for n in S.PROGRAMS:
        for stage,st in model['programs'][n]['stages'].items():
            names=[f['name'] for f in st['functions']]
            if n in ('position','rendertype_text'):
                check(names==['linear_fog','linear_fog_fade','fog_distance','main'],'all actual imported fog functions retained')
                check(len(st['source_units']['include_edges'])==1 and st['source_units']['include_edges'][0]['include']==S.RESOURCE_PREFIX+'include/fog.glsl','actual include resource provenance')
            else:check(names==['main'] and not st['source_units']['include_edges'],'no invented includes/helper algorithms')
    add('real-fog-include-closure-and-no-invented-lighting-or-depth-algorithm')
    text=model['programs']['rendertype_text'];check([(d['name'],d['set'],d['binding'],d['stages']) for d in text['samplers']]==[('Sampler0',1,0,['fragment']),('Sampler2',1,1,['vertex'])],'original JSON ordinal sampler mapping across stages')
    check('UV2 / 16' in text['stages']['vertex']['source'] and 'texelFetch(Sampler2' in text['stages']['vertex']['source'],'signed integer lightmap addressing unchanged')
    check('color.a < 0.1' in text['stages']['fragment']['source'] and 'color.a == 0.0' in model['programs']['rendertype_gui']['stages']['fragment']['source'],'different original discard thresholds preserved')
    add('text-vertex-lightmap-and-fragment-atlas-descriptors-original-integer-divide-discard')
    for n,p in model['programs'].items():
        u=p['uniform_block'];fog=n in ('position','rendertype_text');check(u['size']==(192 if fog else 144) and (u['set'],u['binding'])==(0,0),'complete shared std140 block')
        offsets={r['name']:r['offset'] for r in u['members']};check(offsets['ModelViewMat']==0 and offsets['ProjMat']==64 and offsets['ColorModulator']==128,'original mat4/vector offsets')
        if fog:check([offsets[k] for k in ('FogStart','FogEnd','FogColor','FogShape')]==[144,148,160,176],'fog scalar/vector/int std140 offsets')
        raw=S.pack_uniforms(u);check(raw.hex()==p['default_uniform_bytes_hex'],'exact original JSON defaults packed')
        if fog:check(raw[152:160]==bytes(8) and raw[180:192]==bytes(12),'all std140 gaps initialized without shifting fields')
        values={r['name']:list(r['values']) for r in u['members']};values['ModelViewMat']=list(range(1,17));raw=S.pack_uniforms(u,values)
        check(list(struct.unpack_from('<16f',raw,0))==list(range(1,17)),'mat4 column-major scalar sequence copied unchanged, no transpose')
    add('all-seven-std140-offsets-gaps-original-defaults-and-matrix-no-transpose')
    u=text['uniform_block'];values={r['name']:list(r['values']) for r in u['members']}
    for name,value in (('FogShape',[1<<31]),('FogShape',[1.0]),('ColorModulator',[float('nan'),1,1,1]),('ColorModulator',[1e300,1,1,1]),('ModelViewMat',[1])):
        altered=copy.deepcopy(values);altered[name]=value;rejects(lambda:S.pack_uniforms(u,altered),'typed finite full uniform snapshot')
    partial=copy.deepcopy(values);partial.pop('ProjMat');rejects(lambda:S.pack_uniforms(u,partial),'partial snapshot cannot silently use defaults')
    add('uniform-packer-rejects-partial-overflow-nonfinite-and-type-mismatch')
    for name,raw in resources.items():
        bad=dict(resources);at=len(raw)//2;bad[name]=raw[:at]+bytes([raw[at]^1])+raw[at+1:]
        rejects(lambda:S.project(bad,classes,context),'every original JSON/GLSL/include byte identity')
    add('all22-original-resource-identity-mutations-reject')
    for name,raw in classes.items():
        bad=dict(classes);at=len(raw)//2;bad[name]=raw[:at]+bytes([raw[at]^1])+raw[at+1:]
        rejects(lambda:S.project(resources,bad,context),'every original source Class identity')
    altered=copy.deepcopy(context);altered['Object_array']['id']=58257;rejects(lambda:S.project(resources,classes,altered),'server IDs cannot masquerade as client source namespace')
    add('all11-Class-identities-and-server-client-namespace-alias-reject')
    changed=S.project(resources,classes,context,resource_epoch='original-pack/reload2');check(changed['cache_key']!=model['cache_key'],'reload/priority epoch invalidates unchanged bytes')
    bundle=S.canonical(S.ORIGINAL_IDENTITIES['classes']);a=dict(id='identity-A',version='1',input_SHA256=bundle,output_SHA256=bundle);b=dict(id='identity-B',version='1',input_SHA256=bundle,output_SHA256=bundle)
    chain=S.project(resources,classes,context,transform_chain=[a,b]);reverse=S.project(resources,classes,context,transform_chain=[b,a]);check(len({model['cache_key'],chain['cache_key'],reverse['cache_key']})==3,'ordered identity-transform cache identity')
    b['version']='2';version=S.project(resources,classes,context,transform_chain=[a,b]);check(version['cache_key']!=chain['cache_key'],'transform version invalidates unchanged original Class bytes')
    nonidentity=dict(a,output_SHA256='0'*64);rejects(lambda:S.project(resources,classes,context,transform_chain=[nonidentity]),'changed transformed Class bytes require new source profile')
    fake=dict(a,input_SHA256='0'*64,output_SHA256='0'*64);rejects(lambda:S.project(resources,classes,context,transform_chain=[fake]),'identity transform must identify actual source bundle')
    add('resource-reload-ordered-transform-version-cache-invalidation-and-nonidentity-refusal')
    root='assets/minecraft/shaders/core/test.vsh';inc='assets/minecraft/shaders/include/fog.glsl'
    sample={root:b'#version 150\n#moj_import <fog.glsl>\n#moj_import <fog.glsl>\nvoid main(){}\n',inc:b'#version 150\nfloat f(){return 1.0;}\n'}
    expanded,origin=S.expand(root,sample);check(expanded.count('float f()')==1 and [e['expanded_once'] for e in origin['include_edges']]==[True,False],'bounded duplicate-include expansion once')
    for raw in (b'#version 150\n#moj_import <../fog.glsl>\n',b'#version 150\n#extension bogus: enable\n'):
        bad=dict(sample);bad[root]=raw;rejects(lambda:S.expand(root,bad),'unsafe/unsupported preprocess directives')
    bad=dict(sample);bad[inc]=b'#version 150\n#moj_import <fog.glsl>\n';rejects(lambda:S.expand(root,bad),'cyclic actual include path')
    rejects(lambda:S.parse_glsl('uniform float A; uniform float A; void main(){}'),'duplicate global source declaration')
    add('include-dedup-cycle-traversal-directive-and-global-declaration-refusal')
    # A caller cannot rehash a corrupted generated model/source proof to bypass
    # replay of the locked archive and actual original Source conversion.
    for label,mutate in (
        ('uniform-offset',lambda m:m['programs']['position']['uniform_block']['members'][2].update(offset=132)),
        ('shader-main',lambda m:m['programs']['position_tex_color']['stages']['fragment'].update(source=m['programs']['position_tex_color']['stages']['fragment']['source'].replace('color.a < 0.1','color.a < 0.2'))),
        ('source-namespace',lambda m:m['source_context'].update(class_capacity=1))):
        d=work/label;d.mkdir();altered=copy.deepcopy(model);mutate(altered);mr=S.save(d/'source-model.json',altered);pr=copy.deepcopy(proof);pr['source_model']=mr;pf=S.save(d/'verification.json',pr)
        rejects(lambda:B.source_inputs(pf['path']),'forged generated model '+label)
    d=work/'emitted-glsl';d.mkdir();pr=copy.deepcopy(proof);source=pr['units'][0]['source'];raw=Path(source['path']).read_text().replace('gl_Position = ProjMat','gl_Position = -ProjMat');pr['units'][0]['source']=S.save(d/'changed.vert',raw);pf=S.save(d/'verification.json',pr)
    rejects(lambda:B.source_inputs(pf['path']),'forged emitted GLSL source')
    add('rehashed-generated-model-GLSL-UBO-and-namespace-cannot-bypass-original-replay')
    return cases

def mutate_instruction(raw,predicate,change):
    words=list(struct.unpack('<'+'I'*(len(raw)//4),raw));at=5
    while at<len(words):
        n,op=words[at]>>16,words[at]&65535;a=words[at+1:at+n]
        if predicate(op,a):
            changed=change(a);check(len(changed)==len(a),'fixed instruction mutation');words[at+1:at+n]=changed;return struct.pack('<'+'I'*len(words),*words)
        at+=n
    return None

def spirv_tests(path,model):
    m=S.unique_json(Path(path).read_bytes());check(m['verified'] and m['profile']==S.PROFILE and m['complete_actual_canonical_SPIRV_equal'] and m['all14_stage_interfaces_closed'],'Root real SPIR-V build authority')
    for r in m['inputs']:S.checked(r)
    check(S.unique_json(S.checked(m['source_model']).read_bytes())==model,'same exact original Source model')
    check(len(m['units'])==14,'all14 real modules');negative=0
    for u in m['units']:
        raw=S.checked(u['SPIRV']).read_bytes();check(raw==S.checked(u['canonical_SPIRV']).read_bytes(),'whole actual/canonical SPIR-V equality')
        p=model['programs'][u['program']];check(json.loads(json.dumps(F.reflect_spirv(raw,u['stage'],p)))==u['reflection'],'exact JSON-normalized real-module reflection replay')
        mutations=[
            mutate_instruction(raw,lambda o,a:o==71 and a[1]==30,lambda a:[*a[:2],a[2]+1]),
            mutate_instruction(raw,lambda o,a:o==71 and a[1]==34,lambda a:[*a[:2],a[2]+3]),
            mutate_instruction(raw,lambda o,a:o==71 and a[1]==33,lambda a:[*a[:2],a[2]+2]),
            mutate_instruction(raw,lambda o,a:o==72 and a[2]==35,lambda a:[*a[:3],a[3]+4]),
            mutate_instruction(raw,lambda o,a:o==72 and a[2]==7,lambda a:[*a[:3],8]),
            mutate_instruction(raw,lambda o,a:o==72 and a[2]==5,lambda a:[*a[:2],4]),
            mutate_instruction(raw,lambda o,a:o==22 and a[1]==32,lambda a:[a[0],64]),
            b'\0\0\0\0'+raw[4:],raw[:-4]]
        for changed in mutations:
            if changed is not None:rejects(lambda:F.reflect_spirv(changed,u['stage'],p),'actual SPIR-V interface/layout/type/header mutation');negative+=1
    return dict(build_manifest=S.artifact(path),real_original_modules_checked=14,negative_actual_module_mutations=negative,
                SPIRV_compiler_executed_by_this_test=False,SPIRV_Tools_execution_delegated_to_build_manifest=True)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source-verification',type=Path,required=True);p.add_argument('--receipt',type=Path,required=True);p.add_argument('--build-manifest',type=Path);a=p.parse_args()
    proof,model,direct=B.source_inputs(a.source_verification)
    work=ROOT/'.boom'/'ui-shader-source-tests'/uuid4().hex;work.mkdir(parents=True)
    cases=source_tests(proof,model,work);spv=spirv_tests(a.build_manifest,model) if a.build_manifest else None
    if spv:cases.append('all14-real-SPIRV-source-interfaces-and-negative-layout-descriptor-type-mutations')
    result=S.save(a.receipt,dict(verified=True,source_verification=S.artifact(a.source_verification),test_API=S.artifact(__file__),source_only=True,
        case_count=len(cases),cases=cases,SPIRV_build_checks=spv,compiler_executed=False,Native_or_GPU_executed=False,
        original_Java_adapter=False,original_GUI_equivalence=False,full_game_ready=False));print(json.dumps(result))

if __name__=='__main__':main()
