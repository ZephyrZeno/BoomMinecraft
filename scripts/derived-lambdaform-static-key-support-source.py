"""Exact ClassData, full kind2 keys and per-PC roots for static Object/I/J Code."""
import importlib.util
from pathlib import Path
import types
ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
F=load('static_key_support_original','derived-lambdaform-static-key-source.py')
S=load('static_key_support_retained','derived-lambdaform-static-init-support-source.py')
V,B,H,K=S.V,S.B,S.H,S.K
require=F.require
def _static_key(site):
    model=site['key_model'];return model,K.validate_model(model)
def _edits(proof):
    return[(row['before'],row['after'].replace('lambdaform-dmh-static-init',F.PROFILE).replace('static_init','static_key').replace('invokeStaticInit','invokeStatic'))for row in proof['edits']]
_checked,VALIDATOR_SOURCE_INVERSE=H.project(B._validated_slots,_edits(S.VALIDATOR_SOURCE_INVERSE),dict(_static_key=_static_key))
_render,RENDERER_SOURCE_INVERSE=H.project(B.definition_assembly,_edits(S.RENDERER_SOURCE_INVERSE),dict(_static_key=_static_key))

def _validate(namespace,carrier,*,compilation_profile):
    ids=carrier['slots'][0]['call_sites'][0]['key_model']['canonical_type_ids']
    def descriptor(text,*,terminal_member=False,allow_int_result=False):
        parameters,result=F.C.P.signature(text);allowed=('Ljava/lang/Object;','I','J')
        require(parameters and len(parameters)<=32 and result in(('Ljava/lang/Object;','V','I')if allow_int_result else('Ljava/lang/Object;','V'))and
            (parameters[-1]=='Ljava/lang/invoke/MemberName;')==terminal_member and all(kind in allowed for kind in(parameters[:-1]if terminal_member else parameters)),
            'Exact static Object/I/J parameters and terminal control required')
        names={'Ljava/lang/Object;':'Object','I':'I','J':'J','Ljava/lang/invoke/MemberName;':'MemberName'}
        return[ids[names[kind]]for kind in parameters]
    validate=types.FunctionType(_checked.__code__,dict(_checked.__globals__,_dmh_descriptor=descriptor),_checked.__name__,_checked.__defaults__);validate.__kwdefaults__=_checked.__kwdefaults__
    return validate(namespace,carrier,compilation_profile=compilation_profile)

def _reference_maps(namespace,carrier):
    proof=F.N.read(namespace['definition_source']);program=proof['original_entry_program']
    for reserved,compiled in zip(namespace['slots'],carrier['slots']):
        descriptor=reserved['methods'][0]['descriptor'];parameters=F.entry_parameters(descriptor);shape=F.entry_shape(descriptor,program)
        rows=compiled['methods'][0]['reference_maps'];maps={row['pc']:row for row in rows};inputs=shape['input_reference_locals'];locals_=inputs+[shape['member_local']]
        expected={program[0]['pc']:(inputs,[]),program[1]['pc']:(inputs,[0]),program[2]['pc']:(inputs,[0])};operands=[]
        for index,instruction in enumerate(program[3:-3],1):
            expected[instruction['pc']]=(locals_,list(operands))
            if index==len(parameters)or parameters[index]=='Ljava/lang/Object;':operands.append(index-1)
        expected.update({shape['cast_PC']:(locals_,list(operands)),shape['static_PC']:(locals_,list(operands)),shape['return_PC']:(locals_,[])})
        require(len(maps)==len(rows)==len(program)and maps.keys()==expected.keys()and all((maps[pc]['local_slots'],maps[pc]['operand_values'])==value for pc,value in expected.items()),
            'Complete original PC roots required; neither half of category2 J locals nor scalar operands/results are references')

def _canonical_types(sources,carrier):
    names={'Object':'java/lang/Object','MemberName':'java/lang/invoke/MemberName','I':'I','J':'J','V':'V'}
    originals={name:sources.type_names['bootstrap',value]for name,value in names.items()}
    require(all(row['kind']==(1 if name in('Object','MemberName')else 0)for name,row in originals.items()),
        'Original reference and primitive type index required')
    expected={name:row['id']for name,row in originals.items()}
    for slot in carrier['slots']:
        require(isinstance(slot.get('call_sites'),list)and len(slot['call_sites'])==1 and
            isinstance(slot['call_sites'][0].get('key_model'),dict),'One original static key model required')
        ids=slot['call_sites'][0]['key_model'].get('canonical_type_ids',{})
        require(all(ids.get(name)==value for name,value in expected.items()),
            'Static key canonical types must match the independently pinned original type index')

validate,VALIDATE_SOURCE_INVERSE=H.project(V.validate,[
    ("'StaticVirtualSignaturePolymorphic'}and","'StaticKeySignaturePolymorphic'}and"),
    ("groups['StaticVirtualSignaturePolymorphic'][0]['constant']==proof['virtual_constant']","groups['StaticKeySignaturePolymorphic'][0]['constant']==proof['static_constant']"),
    ("site['constant']==proof['virtual_constant']","site['constant']==proof['static_constant']"),
    ("PC=shape['virtual_PC']","PC=shape['static_PC']"),
    ("shape=F.entry_shape(namespace['slots'][0]['methods'][0]['descriptor'],proof['original_entry_program'])","_canonical_types(sources,carrier)\n    _reference_maps(namespace,carrier)\n    shape=F.entry_shape(namespace['slots'][0]['methods'][0]['descriptor'],proof['original_entry_program'])")],dict(F=F,_validate=_validate,_reference_maps=_reference_maps,_canonical_types=_canonical_types))
assembly,ASSEMBLY_SOURCE_INVERSE=H.project(V.assembly,[('signature_kind=1','signature_kind=2')],dict(F=F,validate=validate,_render=_render,VALIDATOR_SOURCE_INVERSE=VALIDATOR_SOURCE_INVERSE,RENDERER_SOURCE_INVERSE=RENDERER_SOURCE_INVERSE))
