"""Replay noninitializing static Source and reject category2 reference confusion."""
import argparse
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
V=load('static_key_Source_retained_tests',ROOT/'tests/derived_lambdaform_virtual_source.py')
S=load('static_key_Source_actual_support',ROOT/'scripts/derived-lambdaform-static-key-support-source.py')
def _map_refusals(sources,namespace,carrier,reject):
    source=S.F;proof=source.N.read(namespace['definition_source']);parameters=source.entry_parameters(namespace['slots'][0]['methods'][0]['descriptor']);shape=source.entry_shape(namespace['slots'][0]['methods'][0]['descriptor'],proof['original_entry_program'])
    cases=[('missing MemberName root',lambda rows:next(row for row in rows if row['pc']==shape['static_PC'])['local_slots'].remove(shape['member_local'])),
        ('foreign map PC',lambda rows:rows[0].update(pc=proof['original_entry_program'][-1]['next'])),('duplicate map PC',lambda rows:rows.append(copy.deepcopy(rows[0])))]
    for index,kind in zip(shape['argument_local_slots'],parameters):
        if kind=='Ljava/lang/Object;':continue
        for half in range(2 if kind in('J','D')else 1):
            position=index+half;cases.append(('scalar local '+str(position)+' treated as reference',lambda rows,position=position:rows[0]['local_slots'].append(position)))
    if any(kind!='Ljava/lang/Object;'for kind in parameters):cases.append(('scalar operand treated as reference',lambda rows:next(row for row in rows if row['pc']==shape['static_PC'])['operand_values'].insert(0,0)))
    for name,change in cases:
        bad=copy.deepcopy(carrier);change(bad['slots'][0]['methods'][0]['reference_maps']);reject(name,lambda bad=bad:S.validate(sources,namespace,bad,namespace['definition_source']))
    for scalar in('J','F','D'):
        if scalar not in parameters:continue
        original_ids=carrier['slots'][0]['call_sites'][0]['key_model']['canonical_type_ids']
        for name in('Object','I','J','F','D'):
            if name==scalar or name not in original_ids:continue
            bad=copy.deepcopy(carrier);site=bad['slots'][0]['call_sites'][0];model=site['key_model'];old=model['canonical_type_ids'][scalar];alias=model['canonical_type_ids'][name];model['canonical_type_ids'][scalar]=alias
            for field in('full_parameter_type_IDs','canonical_parameter_type_IDs','user_parameter_type_IDs'):model[field]=[alias if value==old else value for value in model[field]]
            for field in('raw_parameter_type_ids','user_parameter_type_ids'):site[field]=[alias if value==old else value for value in site[field]]
            raw=bytearray.fromhex(model['canonical_BSGN_hex'])
            for index,value in enumerate(model['full_parameter_type_IDs']):struct.pack_into('<I',raw,64+4*index,value)
            ids=model['canonical_type_ids'];struct.pack_into('<I',raw,24,sum(2 if value in(ids.get('J'),ids.get('D'))else 1 for value in model['full_parameter_type_IDs']))
            model['canonical_BSGN_hex']=raw.hex();model['canonical_BSGN_SHA256']=hashlib.sha256(raw).hexdigest()
            assert S.K.validate_model(model)==raw,'Complete internally consistent alias packet is the negative input'
            reject('foreign canonical '+scalar+' aliases '+name,lambda bad=bad:S.validate(sources,namespace,bad,namespace['definition_source']))
        bad=copy.deepcopy(carrier);bad['slots'][0]['call_sites'][0]['key_model']['canonical_type_ids'].pop(scalar);reject('missing canonical '+scalar,lambda bad=bad:S.validate(sources,namespace,bad,namespace['definition_source']))
run,SOURCE_INVERSE=S.H.project(V.run,[
    ("shape['virtual_PC']","shape['static_PC']"),("b['kind']=='StaticVirtualSignaturePolymorphic'","b['kind']=='StaticKeySignaturePolymorphic'"),
    ('all eight kind1 keys replay','all eight kind2 keys replay'),('missing virtual call','missing static call'),
    ('S.__file__,F.__file__','S.__file__,S.T.__file__,F.__file__'),
    ("store_value=75+(shape['argument_count']+1)%4 if 75<=store['opcode']<=78 else shape['argument_count']-1","store_value=75+(store['opcode']-75+1)%4 if 75<=store['opcode']<=78 else(code[store_offset]+1)&255"),
    ('changed[offset]=value;file=',"changed[offset]=value;assert changed!=code,'Negative input must change original Code';file="),
    ("    key=carrier['slots'][0]['call_sites'][0]['key_model']","        _map_refusals(sources,ns,carrier,reject)\n    key=carrier['slots'][0]['call_sites'][0]['key_model']")],dict(S=S,F=S.F,C=S.F.C,K=S.K,_map_refusals=_map_refusals,__file__=__file__))
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('preparation','compiler-slots','support','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
