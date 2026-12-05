"""Complete ClassData support and independent kind2 keys for static-init Code."""
import importlib.util
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
F=load('static_init_support_original','derived-lambdaform-static-init-source.py')
V=load('static_init_support_previous','derived-lambdaform-virtual-support-source.py')
B=V.B;H=V.H
K=load('static_init_support_kind2','method-handle-link-static-key-source.py')
require=F.require

def _static_key(site):
    model=site['key_model'];return model,K.validate_model(model)

def _reference_maps(namespace,carrier):
    for reserved,compiled in zip(namespace['slots'],carrier['slots']):
        descriptor=reserved['methods'][0]['descriptor'];parameters=F.entry_parameters(descriptor)
        proof=F.N.read(namespace['definition_source']);shape=F.entry_shape(descriptor,proof['original_entry_program'])
        rows=compiled['methods'][0]['reference_maps'];maps={row['pc']:row for row in rows};program=proof['original_entry_program']
        inputs=shape['input_reference_locals'];locals_=inputs+[len(parameters)];expected={program[0]['pc']:(inputs,[]),program[1]['pc']:(inputs,[0]),program[2]['pc']:(inputs,[0])};operands=[]
        for index,instruction in enumerate(program[3:-3],1):
            expected[instruction['pc']]=(locals_,list(operands))
            if index==len(parameters)or parameters[index]!='I':operands.append(index-1)
        expected.update({shape['cast_PC']:(locals_,list(operands)),shape['static_PC']:(locals_,list(operands)),shape['return_PC']:(locals_,[])})
        require(len(maps)==len(rows)==len(program)and maps.keys()==expected.keys()and
            all((maps[pc]['local_slots'],maps[pc]['operand_values'])==value for pc,value in expected.items()),
            'Original reference locals/control operands required; exact I slots and result cannot be GC roots')

_validate,VALIDATOR_SOURCE_INVERSE=H.project(B._validated_slots,[
    ("'lambdaform-mh-static-entry'), \"Unknown hidden support compilation profile\"","'lambdaform-mh-static-entry', 'lambdaform-dmh-static-init'), \"Unknown hidden support compilation profile\""),
    ("special = compilation_profile == 'lambdaform-dmh-special'","static_init = compilation_profile == 'lambdaform-dmh-static-init'\n    special = static_init or compilation_profile == 'lambdaform-dmh-special'"),
    ("entry_name = 'delegate' if delegate else 'invokeSpecial' if special else","entry_name = 'invokeStaticInit' if static_init else 'delegate' if delegate else 'invokeSpecial' if special else"),
    ("signature_kind = 'StaticSpecialSignaturePolymorphic' if special else","signature_kind = 'StaticKeySignaturePolymorphic' if static_init else 'StaticSpecialSignaturePolymorphic' if special else"),
    ('key, raw_key = _special_key(site)','key, raw_key = _static_key(site) if static_init else _special_key(site)'),
    ('_require(len(raw_types) >= 2, "Zero-user-argument DMH sites are not in this support profile")','_require(len(raw_types) >= (1 if static_init else 2), "Original raw static/receiver argument domain required")'),
    ("site['signature_kind'] == 3","site['signature_kind'] == (2 if static_init else 3)"),
    ('(7 if special else 6 if dmh else 4)','(6 if static_init else 7 if special else 6 if dmh else 4)'),
    ('(46749 if special else 46748 if dmh else 46746)','(46748 if static_init else 46749 if special else 46748 if dmh else 46746)')],dict(_static_key=_static_key))

_render,RENDERER_SOURCE_INVERSE=H.project(B.definition_assembly,[
    ("if compilation_profile == 'lambdaform-dmh-special':\n        symbols.discard","if compilation_profile in ('lambdaform-dmh-special','lambdaform-dmh-static-init'):\n        symbols.discard"),
    ("if compilation_profile == 'lambdaform-dmh-special':\n        _require(all(root_symbol != site['key_symbol']","if compilation_profile in ('lambdaform-dmh-special','lambdaform-dmh-static-init'):\n        _require(all(root_symbol != site['key_symbol']"),
    ("if compilation_profile == 'lambdaform-dmh-special':\n                key, raw_key = _special_key(site)","if compilation_profile in ('lambdaform-dmh-special','lambdaform-dmh-static-init'):\n                key, raw_key = _static_key(site) if compilation_profile == 'lambdaform-dmh-static-init' else _special_key(site)")],dict(_static_key=_static_key))

validate,VALIDATE_SOURCE_INVERSE=H.project(V.validate,[
    ("'StaticVirtualSignaturePolymorphic'}and","'StaticKeySignaturePolymorphic'}and"),
    ("groups['StaticVirtualSignaturePolymorphic'][0]['constant']==proof['virtual_constant']","groups['StaticKeySignaturePolymorphic'][0]['constant']==proof['static_constant']"),
    ("site['constant']==proof['virtual_constant']","site['constant']==proof['static_constant']"),
    ("PC=shape['virtual_PC']","PC=shape['static_PC']"),
    ("shape=F.entry_shape(namespace['slots'][0]['methods'][0]['descriptor'],proof['original_entry_program'])","_reference_maps(namespace,carrier)\n    shape=F.entry_shape(namespace['slots'][0]['methods'][0]['descriptor'],proof['original_entry_program'])")],dict(F=F,_validate=_validate,_reference_maps=_reference_maps))

assembly,ASSEMBLY_SOURCE_INVERSE=H.project(V.assembly,[],dict(F=F,validate=validate,_render=_render,
    VALIDATOR_SOURCE_INVERSE=VALIDATOR_SOURCE_INVERSE,RENDERER_SOURCE_INVERSE=RENDERER_SOURCE_INVERSE))
