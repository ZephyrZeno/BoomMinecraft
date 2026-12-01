"""Pure Source contract/reference for the finite seven-program ASM UBO writer."""
from pathlib import Path
import argparse
import copy
import hashlib
import importlib.util
import json
import re
import struct
import sys

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ROOT=next(p for p in (HERE,*HERE.parents) if (p/'Cargo.toml').is_file() and (p/'scripts/vulkan-ui-shader-source.py').is_file())
FILES=(ROOT/'native/providers/vulkan_ui_uniform_snapshot_v1.asm',Path(__file__).resolve(),
       ROOT/'scripts/vulkan-ui-uniform-build.py',ROOT/'tests/vulkan_ui_uniform_source.py',
       ROOT/'tests/vulkan_ui_uniform_native.py',ROOT/'docs/VULKAN_UI_UNIFORM_SNAPSHOT.md')
EXPORTS=('boom_ui_uniform_input_size_v1','boom_ui_uniform_snapshot_size_v1',
         'boom_ui_uniform_snapshot_write_v1','boom_ui_uniform_snapshot_acquire_v1')
MAGIC=0x31554942
BEGIN='; BEGIN SOURCE-DERIVED DESCRIPTORS\n'
END='; END SOURCE-DERIVED DESCRIPTORS\n'

def check(value,message):
    if not value:raise ValueError(message)

def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec)
    sys.modules[name]=m;spec.loader.exec_module(m);return m

B=module('uniform667_original_shader_source_build',ROOT/'scripts/vulkan-ui-shader-build.py')
S=B.S
def artifact(path):return S.artifact(path)
def checked(ref):return S.checked(ref)
def read(path):return S.unique_json(Path(path).read_bytes())
def save(path,value):return S.save(path,value)

def derive(model):
    """Bind policy to replayed original layouts and actual gfn/faz Code records."""
    check(model['profile']==S.PROFILE and tuple(model['programs'])==S.PROGRAMS,'exact664 seven-program Source profile')
    names=('ModelViewMat','ProjMat','ColorModulator','FogStart','FogEnd','FogColor','FogShape')
    types=('mat4','mat4','vec4','float','float','vec4','int')
    counts=(16,16,4,1,1,4,1)
    input_offsets=(16,80,144,160,164,168,184)
    output_offsets=(0,64,128,144,148,160,176)
    programs=[]
    for pid,name in enumerate(S.PROGRAMS,1):
        p=model['programs'][name];u=p['uniform_block'];fog=name in ('position','rendertype_text');n=7 if fog else 3
        check((u['set'],u['binding'],u['layout'],u['column_major'],u['size'])==(0,0,'std140',True,192 if fog else 144),'complete shared original std140 shape')
        check(len(u['members'])==n,'complete uniform member count')
        spans=[];members=[]
        for i,m in enumerate(u['members']):
            check((m['name'],m['type'],m['count'],m['offset'],m['size'])==(names[i],types[i],counts[i],output_offsets[i],counts[i]*4),'actual original member order/type/count/offset')
            check((m['matrix_stride'],m['column_major'])==((16,True) if i<2 else (None,None)),'original column-major mat4 stride')
            members.append({k:m[k] for k in ('name','type','count','offset','size','alignment','matrix_stride','column_major')})
            spans.append(dict(name=m['name'],input_offset=input_offsets[i],output_offset=m['offset'],bytes=m['size'],type=m['type']))
        programs.append(dict(id=pid,name=name,input_bytes=188 if fog else 160,std140_bytes=u['size'],snapshot_bytes=u['size']+32,
            present_mask=127 if fog else 7,float_components=42 if fog else 36,
            uniform_block=dict(set=0,binding=0,layout='std140',column_major=True,size=u['size'],members=members),copy_spans=spans))
    java=model['Java_source'];suppliers=java['uniform_suppliers']
    check(tuple(suppliers)==names and suppliers['ModelViewMat']['local_operands'][0]['local']==2 and suppliers['ProjMat']['local_operands'][0]['local']==3,'real per-draw matrix arguments')
    getters={'ColorModulator':'getShaderColor','FogStart':'getShaderFogStart','FogEnd':'getShaderFogEnd','FogColor':'getShaderFogColor','FogShape':'getShaderFogShape'}
    for name,getter in getters.items():check(suppliers[name]['value_calls'][0]['member']['name']==getter,'real dynamic uniform getter')
    check(java['matrix_source']['setter']['descriptor']=='(Lorg/joml/Matrix4f;)V' and
          java['matrix_source']['upload']['name']=='k','actual faz matrix source signatures')
    core=dict(schema='original_seven_UI_uniform_snapshot_contract_v1',shader_profile=S.PROFILE,
        shader_Source_cache_key=model['cache_key'],programs=programs,
        original_Java_uniform_suppliers=copy.deepcopy(suppliers),original_matrix_Source=copy.deepcopy(java['matrix_source']),
        original_uniform_Code=copy.deepcopy([r for r in java['methods'] if
            (r['owner']=='gfn' and r['declared_slot'] in (0,18)) or (r['owner']=='faz' and r['declared_slot'] in (33,38))]),
        original_Class={k:java['classes'][k] for k in ('gfn','faz','com/mojang/blaze3d/systems/RenderSystem')},
        input=dict(magic=MAGIC,ABI=1,header_bytes=16,header_fields=['magic:u32','ABI:u32','program:u32','present_mask:u32'],alignment=4),
        snapshot=dict(ABI=1,header_bytes=32,alignment=16,states=dict(empty=0,writing=1,ready=2),
            fields=dict(state=0,ABI=4,program=8,std140_bytes=12,layout_tag=16,reserved_zero=24,payload=32)),
        status=dict(OK=0,INPUT_SPAN=1,OUTPUT_SPAN=2,OVERLAP=3,INPUT_ABI=4,PROGRAM=5,FIELDS=6,NONFINITE=7,DESTINATION_STATE=8),
        numeric_policy='bit-preserving finite IEEE754 binary32; signed32 FogShape copied without float reinterpretation',
        publication='all input validation on private stack capture, then atomic empty->writing claim, cached payload stores, ready release',
        reference=dict(module='scripts/vulkan-ui-shader-source.py',function='pack_uniforms',complete_explicit_values_required=True,JSON_defaults_used=False),
        original_Java_adapter=False,Vulkan_or_GPU_execution=False,full_game_ready=False)
    key=S.canonical(core);core['contract_SHA256']=key;core['layout_tag']=int(key[:16],16)
    return core

def load_contract(shader_source_verification):
    proof,model,_=B.source_inputs(shader_source_verification)
    return derive(model),proof

def descriptor_text(contract):
    s='UI_LAYOUT_TAG EQU 0'+format(contract['layout_tag'],'016X')+'h\n.const\nALIGN 16\nui_uniform_descriptors_v1 LABEL DWORD\n'
    for p in contract['programs']:s+=' DWORD '+','.join(map(str,(p['input_bytes'],p['std140_bytes'],p['present_mask'],p['snapshot_bytes'])))+'\n'
    return s

def verify_assembly(path,contract):
    source=Path(path).read_text(encoding='utf-8')
    check(source.count(BEGIN)==source.count(END)==1,'single Source-derived descriptor region')
    check(source.split(BEGIN,1)[1].split(END,1)[0]==descriptor_text(contract),'ASM descriptor/tag table equals original Source policy')
    check(tuple(re.findall(r'(?m)^PUBLIC (\w+)$',source))==EXPORTS,'closed CPU snapshot ABI exports')
    check(not re.search(r'(?m)^EXTERN\b',source),'self-contained CPU component has no runtime fallback imports')
    return artifact(path)

def program(contract,pid):
    check(type(pid)is int and 1<=pid<=7,'finite original program ID')
    return contract['programs'][pid-1]

def explicit_input(contract,pid,values):
    """Reference/build utility only. Never substitutes original JSON defaults."""
    p=program(contract,pid);check(type(values)is dict,'complete explicit per-draw values')
    expected=S.pack_uniforms(p['uniform_block'],values)
    raw=bytearray(p['input_bytes']);struct.pack_into('<4I',raw,0,MAGIC,1,pid,p['present_mask'])
    for span in p['copy_spans']:
        values_one=values[span['name']];fmt='i' if span['type']=='int' else 'f'
        encoded=struct.pack('<'+fmt*len(values_one),*values_one);raw[span['input_offset']:span['input_offset']+len(encoded)]=encoded
    return bytes(raw),expected

def copy_plan_reference(contract,pid,raw):
    """Apply only Source-derived layout spans, separately from664's packer."""
    p=program(contract,pid);check(len(raw)==p['input_bytes'],'exact typed input extent')
    check(struct.unpack_from('<4I',raw)==(MAGIC,1,pid,p['present_mask']),'complete typed input header')
    for at in range(16,16+4*p['float_components'],4):check(struct.unpack_from('<I',raw,at)[0]&0x7f800000!=0x7f800000,'finite binary32 source value')
    result=bytearray(p['std140_bytes'])
    for row in p['copy_spans']:result[row['output_offset']:row['output_offset']+row['bytes']]=raw[row['input_offset']:row['input_offset']+row['bytes']]
    return bytes(result)

def values_for(contract,pid,seed=1):
    p=program(contract,pid);values={}
    for m in p['uniform_block']['members']:
        if m['name']=='ModelViewMat':value=[float(seed*31+i)*(-1 if i%3==0 else 1)+0.25 for i in range(16)]
        elif m['name']=='ProjMat':value=[float(seed*53+2*i)+0.5 for i in range(16)]
        elif m['name']=='ColorModulator':value=[-0.0,0.125*seed,0.625,-1.25]
        elif m['name']=='FogStart':value=[-3.5*seed]
        elif m['name']=='FogEnd':value=[17.25*seed]
        elif m['name']=='FogColor':value=[0.25,-0.5,0.75,1.0]
        else:value=[-1234567*seed]
        values[m['name']]=value
    return values

def fresh_output(path):
    out=Path(path).resolve();check(any(out.is_relative_to(ROOT/n) for n in ('.boom','target','dist')) and not out.exists(),'fresh project ignored output required')
    out.mkdir(parents=True);return out

def prepare(output,shader_source_verification,assembly=None):
    assembly=Path(assembly or FILES[0]).resolve();out=fresh_output(output)
    contract,shader_proof=load_contract(shader_source_verification);asm=verify_assembly(assembly,contract)
    refs=[artifact(p) for p in (shader_source_verification,B.__file__,S.__file__,B.F.__file__,ROOT/'docs/VULKAN_UI_SHADER_SOURCE.md')]
    refs+=shader_proof['inputs']+[shader_proof['source_model']]+[u['source'] for u in shader_proof['units']]
    refs+=[artifact(path) for path in FILES];refs+=[asm]
    unique={r['path'].casefold():r for r in refs};inputs=list(unique.values())
    c=save(out/'contract.json',contract)
    for r in inputs:checked(r)
    return save(out/'verification.json',dict(verified=True,source_only=True,contract=c,assembly=asm,
        shader_source_verification=artifact(shader_source_verification),inputs=inputs,inputs_before_after_equal=True,
        original_gfn_faz_Code_replayed=True,seven_original_uniform_layouts_closed=True,
        full_explicit_dynamic_input=True,JSON_defaults_are_not_runtime_values=True,
        assembler_executed=False,Native_executed=False,GPU_or_Java_adapter=False,full_game_ready=False))

def load_prepared(verification):
    proof=read(verification);check(proof['verified'] and proof['source_only'],'Source-only snapshot proof required')
    for r in proof['inputs']:checked(r)
    contract=read(checked(proof['contract']));replay,_=load_contract(checked(proof['shader_source_verification']))
    check(contract==replay,'complete snapshot contract replay from original source')
    verify_assembly(checked(proof['assembly']),contract)
    return proof,contract

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--shader-source-verification',type=Path,required=True);p.add_argument('--output',type=Path);p.add_argument('--descriptor-only',action='store_true');a=p.parse_args()
    if a.descriptor_only:print(descriptor_text(load_contract(a.shader_source_verification)[0]),end='')
    else:check(a.output is not None,'output required');print(json.dumps(prepare(a.output,a.shader_source_verification)))
