"""Source-checked ClassData support and kind1 keys for actual DMH virtual Code."""
import importlib.util
from pathlib import Path
import types


ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
F=load('virtual_support_original_DMH','derived-lambdaform-virtual-source.py')
B=load('virtual_support_previous_support','derived-hidden-support-source.py')
K=load('virtual_support_original_keys','method-handle-link-virtual-source.py')
H=load('virtual_support_projection','normal-lambda-initializer-source.py')
require=F.require

def _virtual_key(site):
    model=site['key_model'];return model,K.validate_model(model)

_validate,VALIDATOR_SOURCE_INVERSE=H.project(B._validated_slots,[
    ("'lambdaform-mh-static-entry'), \"Unknown hidden support compilation profile\"","'lambdaform-mh-static-entry', 'lambdaform-dmh-virtual'), \"Unknown hidden support compilation profile\""),
    ("special = compilation_profile == 'lambdaform-dmh-special'","virtual = compilation_profile == 'lambdaform-dmh-virtual'\n    special = virtual or compilation_profile == 'lambdaform-dmh-special'"),
    ("entry_name = 'delegate' if delegate else 'invokeSpecial' if special else","entry_name = 'invokeVirtual' if virtual else 'delegate' if delegate else 'invokeSpecial' if special else"),
    ("signature_kind = 'StaticSpecialSignaturePolymorphic' if special else","signature_kind = 'StaticVirtualSignaturePolymorphic' if virtual else 'StaticSpecialSignaturePolymorphic' if special else"),
    ('key, raw_key = _special_key(site)','key, raw_key = _virtual_key(site) if virtual else _special_key(site)'),
    ("site['signature_kind'] == 3","site['signature_kind'] == (1 if virtual else 3)"),
    ('(7 if special else 6 if dmh else 4)','(5 if virtual else 7 if special else 6 if dmh else 4)'),
    ('(46749 if special else 46748 if dmh else 46746)','(46747 if virtual else 46749 if special else 46748 if dmh else 46746)')],dict(_virtual_key=_virtual_key))

_render,RENDERER_SOURCE_INVERSE=H.project(B.definition_assembly,[
    ("if compilation_profile == 'lambdaform-dmh-special':\n        symbols.discard","if compilation_profile in ('lambdaform-dmh-special','lambdaform-dmh-virtual'):\n        symbols.discard"),
    ("if compilation_profile == 'lambdaform-dmh-special':\n        _require(all(root_symbol != site['key_symbol']","if compilation_profile in ('lambdaform-dmh-special','lambdaform-dmh-virtual'):\n        _require(all(root_symbol != site['key_symbol']"),
    ("if compilation_profile == 'lambdaform-dmh-special':\n                key, raw_key = _special_key(site)","if compilation_profile in ('lambdaform-dmh-special','lambdaform-dmh-virtual'):\n                key, raw_key = _virtual_key(site) if compilation_profile == 'lambdaform-dmh-virtual' else _special_key(site)")],dict(_virtual_key=_virtual_key))


def validate(sources,namespace,carrier,definition_source):
    proof=F.N.read(definition_source)
    require(proof==F.qualify(sources,namespace['parent'],namespace['capture'])and namespace['definition_source']==definition_source,
        'Complete actual DMH virtual source required')
    require(namespace['definition_profile']==carrier['profile']==F.PROFILE and F.N.read(carrier['namespace'])==namespace,
        'Exact DMH virtual namespace and compiler carrier required')
    shape=F.entry_shape(namespace['slots'][0]['methods'][0]['descriptor'],proof['original_entry_program'])
    for compiled,reserved in zip(carrier['slots'],namespace['slots']):
        require(compiled['definition']['runtime_type_id']==reserved['type_id']and len(compiled['methods'])==2 and len(compiled['call_sites'])==1 and
            not compiled.get('retained_arrays')and not compiled.get('ordinary_virtual_calls'),
            'Exact carrier and one virtual intrinsic call required')
        groups={}
        for binding in compiled['bindings']:groups.setdefault(binding['kind'],[]).append(binding)
        require(set(groups)=={'ClassLiteral','OwnStaticField','NormalStatic','StaticVirtualSignaturePolymorphic'}and len(groups['NormalStatic'])==2,
            'Only actual original ClassData/internalMemberName and virtual bindings required')
        for name,constant in(('internal_member','internal_constant'),('classdata_member','classdata_constant')):
            member=proof[name];bound=[b for b in groups['NormalStatic']if b['constant']==proof[constant]]
            require(len(bound)==1 and all(bound[0][k]==v for k,v in dict(holder=member['class_id'],declared_slot=member['declared_slot'],method_uid=member['method'],code_sha256=member['code_sha256']).items()),
                'Original helper identity and Code differ')
        require(groups['ClassLiteral'][0]['constant']==proof['self_class_constant']and groups['OwnStaticField'][0]['constant']==proof['static_field_constant']and
            groups['StaticVirtualSignaturePolymorphic'][0]['constant']==proof['virtual_constant'],
            'Original CP binding coverage differs')
        require(compiled['methods'][0]['code_sha256']==proof['entry_Code_SHA256']and compiled['methods'][1]['code_sha256']==proof['initializer_Code_SHA256'],
            'Complete original virtual and initializer Code required')
        site=compiled['call_sites'][0];require(site['occurrences']==[dict(method_ordinal=0,PC=shape['virtual_PC'],opcode=184)]and site['constant']==proof['virtual_constant']and
            site['invocation_descriptor']==shape['target_descriptor']and site['raw_argument_count']==shape['argument_count'],
            'Exact original virtual call PC required')
        maps={r['pc']:r for r in compiled['methods'][0]['reference_maps']}
        require(maps[0]['local_slots']==shape['input_reference_locals']and maps[shape['return_PC']]['operand_values']==[],
            'Original input roots and non-reference integer result required')
    return _validate(namespace,carrier,compilation_profile=F.PROFILE)


def assembly(sources,namespace,carrier,definition_source,epoch,token,root_symbol):
    def checked(ns,slots,*,compilation_profile):
        require(ns is namespace and slots is carrier and compilation_profile==F.PROFILE,'Only current source-qualified virtual carrier')
        return validate(sources,ns,slots,definition_source)
    render=types.FunctionType(_render.__code__,dict(_render.__globals__,_validated_slots=checked),_render.__name__,_render.__defaults__)
    text=render(namespace,carrier,epoch,token,root_symbol,compilation_profile=F.PROFILE);original=text;edits=[]
    for slot in namespace['slots']:
        cid=slot['type_id'];name='boom_derived_initialize'+str(cid);start=text.index(name+' PROC PRIVATE FRAME\n');end=text.index(name+' ENDP\n',start)+len(name+' ENDP\n');before=text[start:end];after=before
        anchor=' mov rbx,rcx\n';require(after.count(anchor)==1,'One actual initializer Context save')
        after=after.replace(anchor,anchor+f' test rbx,rbx\n jz {name}_null\n cmp DWORD PTR [rbx],0\n jne {name}_done\n cmp QWORD PTR [rbx+16],0\n jne {name}_done\n',1)
        for call in('boom_class_ensure32',f'boom_m{slot["methods"][1]["id"]}_body'):
            anchor=' call '+call+'\n';require(after.count(anchor)==1,'One actual initializer callback');after=after.replace(anchor,anchor+f' cmp DWORD PTR [rbx],0\n jne {name}_done\n cmp QWORD PTR [rbx+16],0\n jne {name}_done\n',1)
        anchor=f' test eax,eax\n jnz {name}_done\n';require(after.count(anchor)==1,'One original Object initializer status');after=after.replace(anchor,f' test eax,eax\n jnz {name}_return\n',1)
        anchor=f'{name}_done:\n mov eax,DWORD PTR [rbx]\n';replacement=f'{name}_done:\n mov eax,DWORD PTR [rbx]\n test eax,eax\n jnz {name}_return\n cmp QWORD PTR [rbx+16],0\n setne al\n jmp {name}_return\n{name}_null:\n mov eax,1\n{name}_return:\n';require(after.count(anchor)==1,'One original initializer result');after=after.replace(anchor,replacement,1)
        text=text[:start]+after+text[end:];edits.append(dict(type_id=cid,before=before,after=after))
    inverse=text
    for edit in reversed(edits):require(inverse.count(edit['after'])==1,'One initializer inverse');inverse=inverse.replace(edit['after'],edit['before'],1)
    require(inverse==original,'Whole previous initializer source inverse')
    return dict(assembly=text,validator_Source_inverse=VALIDATOR_SOURCE_INVERSE,renderer_Source_inverse=RENDERER_SOURCE_INVERSE,
        initializer_Source_inverse=dict(verified=True,whole_original_output_inverse=True,edits=edits),
        signature_kind=1,normal_ClassData_initializer_preserved=True,Object_initializer_failure_status_preserved=True,int_result_is_GC_reference=False,Native_executed=False,full_game_ready=False)
