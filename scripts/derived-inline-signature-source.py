"""Inventory inline BSGN consumers separately from retained keys.

Pure source validation: no packet generation, native calls, cache publication
or assembly mutation. The caller separately compares production ASM outputs.
"""
import importlib.util
from pathlib import Path
import hashlib

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
V=load('inline_virtual_key_source','method-handle-link-virtual-source.py')
S=load('inline_special_key_source','method-handle-link-special-source.py')
D=load('inline_special_double_key_source','method-handle-link-special-double-source.py')
R=load('inline_complete_packet_reader','derived-signature-rebase-source.py')
F=load('inline_original_virtual_Code','derived-lambdaform-virtual-source.py')
K=load('inline_original_static_keys','method-handle-link-static-key-source.py')
T=load('inline_original_static_init_Code','derived-lambdaform-static-init-source.py')
U=load('inline_original_static_key_Code','derived-lambdaform-static-key-source.py')
INTERFACE=load('inline_original_interface_Code','derived-lambdaform-interface-source.py')
require=V.require


def interface_model(site, table, shape, linked):
    """Retain enough of the original kind-4 binding to verify future capacity changes."""
    key = site['key_model']
    require(key['schema'] == 'source_bound_sigpoly_call_site_v1'
            and INTERFACE.bind_key(key, table, shape, linked) == key
            and key['source_epoch'] == table['source_epoch'] and key['namespace_token'] == table['namespace_token']
            and key['caller']['id'] == site['caller_type_id'] and key['constant'] == site['constant']
            and key['signature_kind'] == site['signature_kind'] == 4
            and key['key_symbol'] == site['key_symbol'] and key['label'] == site['label']
            and key['handler'] == site['entry_point'] and site['source_opcode'] == 184
            and key['original_native_declaration']['UID'] == site['original_declaration_uid']
            and site['invocation_descriptor'] == shape['target_descriptor']
            and site['occurrences'] == [dict(method_ordinal=0, PC=shape['interface_PC'], opcode=184)],
            'Expected one original linkToInterface instruction and its bound signature')
    return dict(key, type_capacity=table['type_capacity'], canonical_type_ids=dict(table['canonical_type_ids']),
                interface_shape={k: shape[k] for k in ('target_descriptor', 'argument_count', 'interface_PC')},
                interface_binding={k: linked[k] for k in ('verified', 'kind', 'handler', 'actual_declaration')})


def _interface_packet(model):
    """Reconstruct the packet from the descriptor and the current table, including D48."""
    caller = model['caller']['id']
    cp = model['constant']
    shape = model['interface_shape']
    require(model['signature_symbol'] == f'boom_mhn_sigpoly_key_{caller}_{cp}_184'
            and model['label'] == f'boom_derived_interface_{caller}_{cp}'
            and len(model['original_selected_uses']) == 1
            and model['original_selected_uses'][0]['PCs'] == [shape['interface_PC']]
            and model['original_selected_uses'][0]['class_id'] == caller
            and INTERFACE.bind_key(model, model, shape, model['interface_binding']) == model,
            'Interface packet lost its original receiver, method or descriptor')
    return bytes.fromhex(model['canonical_BSGN_hex'])


def validate_model(model):
    """Keep each original key schema and signature kind independent."""
    require(type(model.get('signature_kind'))is int,'Exact numeric signature kind required')
    if model.get('schema')==V.SCHEMA and model['signature_kind']==1:return V.validate_model(model)
    if model.get('schema')==S.SCHEMA and model['signature_kind']==3:return S.validate_model(model)
    if model.get('schema') in (D.SCHEMA, D.LONG_SCHEMA) and model['signature_kind']==3:return D.validate_model(model)
    if model.get('schema')==K.SCHEMA and model['signature_kind']==2:return K.validate_model(model)
    if model.get('schema')=='source_bound_sigpoly_call_site_v1' and model['signature_kind']==4:
        return _interface_packet(model)
    raise ValueError('Unqualified inline key schema/kind')


def virtual_consumers(namespace,carrier,assembly,bspc,sorts):
    require(namespace['definition_profile']==carrier['profile']=='lambdaform-dmh-virtual'and
        carrier['actual_parent']==namespace['parent']and len(carrier['slots'])==len(namespace['slots'])>0,
        'Complete current virtual-entry namespace and carrier required')
    require(len(sorts)==bspc['type_capacity']==namespace['type_capacity']and
        all(value in range(11)for value in sorts),'Exact current BSPC source domain required')
    raw=F.C.I.Source(F.N.checked(namespace['class_file']).read_bytes())
    original=raw.methods[0];code=raw.code(original)['bytes'];shape=F.entry_shape(original['descriptor'],list(F.C.I.stream(code)))
    code_sha=hashlib.sha256(code).hexdigest()
    blocks=R._blocks(assembly.encode('utf8'));found=set();labels=set();rows=[]
    for slot,reserved in zip(carrier['slots'],namespace['slots']):
        cid=reserved['type_id'];require(slot['definition']['runtime_type_id']==cid and len(slot['call_sites'])==1,
            'One original virtual instruction per reserved definition required')
        site=slot['call_sites'][0];model=site['key_model'];raw=validate_model(model);R._record(raw,bspc,sorts)
        require(model['schema']==V.SCHEMA and model['caller']['id']==site['caller_type_id']==cid and
            model['constant']==site['constant']and site['signature_kind']==1 and 'mode'not in site and
            site['source_opcode']==184 and site['entry_point']==V.HANDLER and site['original_declaration_uid']==46747 and
            model['original_native_declaration']['UID']==46747 and model['original_native_declaration']['Code']is None,
            'Original kind1 Code0 declaration and static site required')
        require(reserved['source_sha256']==namespace['class_file']['digest']['sha256']and
            reserved['methods'][0]['descriptor']==original['descriptor']and reserved['methods'][0]['code_sha256']==code_sha and
            site['occurrences']==[dict(method_ordinal=0,PC=shape['virtual_PC'],opcode=184)]and
            site['invocation_descriptor']==shape['target_descriptor']and site['raw_argument_count']==shape['argument_count']and
            model['full_parameter_type_IDs']==site['raw_parameter_type_ids']and
            model['user_parameter_type_IDs']==site['user_parameter_type_ids']and
            model['full_return_type_ID']==site['return_type_id']and
            model['source_epoch']==bspc['source_epoch']and model['namespace_token']==bspc['namespace_token'],
            'Complete original PC, parameters, result and namespace required')
        key=model['signature_symbol'];label=model['label'];require(key==site['key_symbol']and label==site['label']and key not in found and label not in labels,
            'Unique source-bound inline key and wrapper symbols required')
        require(key in blocks and blocks[key][0]==raw,'Complete stored key differs from source model')
        wrapper=f'{label} PROC FRAME\n .endprolog\n lea r8,{key}\n jmp {V.HANDLER}\n{label} ENDP\n'
        require(assembly.count(wrapper)==1,'Original raw-argv tail wrapper required')
        uses=model['original_selected_uses'];require(len(uses)==1 and uses[0]['UID']==reserved['methods'][0]['id']and uses[0]['PCs']==[shape['virtual_PC']]and
            uses[0]['class_id']==cid and uses[0]['source_sha256']==reserved['source_sha256']and uses[0]['code_sha256']==reserved['methods'][0]['code_sha256'],
            'Inline key must originate in this exact original captured Code')
        found.add(key);labels.add(label);rows.append(dict(ABI=1,role='derived-Class-TYPE-static-init-literal-template'+str(reserved['template_index']),symbol=key,
            caller_type_id=cid,constant=site['constant'],signature_kind=1,current_type_capacity=bspc['type_capacity'],
            full_argument_ids=model['full_parameter_type_IDs'],full_return_id=model['full_return_type_ID'],complete_packet_hex=raw.hex(),
            complete_packet_SHA256=hashlib.sha256(raw).hexdigest(),key_model=model))
    require(found=={name for name,(raw,_)in blocks.items()if raw[:4]==b'BSGN'},'Every stored BSGN consumer must be inventoried')
    return dict(verified=True,schema='source_bound_virtual_inline_consumers_v1',consumers=rows,key_count=len(rows),
        BSPC_type_capacity=bspc['type_capacity'],source_epoch=bspc['source_epoch'],namespace_token=bspc['namespace_token'],
        native_calls_executed=0,new_complete_packets_generated=False,assembly_unchanged=True)


static_init_consumers,STATIC_INIT_SOURCE_INVERSE=K.H.project(virtual_consumers,[
    ("namespace['definition_profile']==carrier['profile']=='lambdaform-dmh-virtual'","namespace['definition_profile']==carrier['profile']=='lambdaform-dmh-static-init'"),
    ("site['signature_kind']==1","site['signature_kind']==2"),
    ("site['original_declaration_uid']==46747","site['original_declaration_uid']==46748"),
    ("model['original_native_declaration']['UID']==46747","model['original_native_declaration']['UID']==46748"),
    ("PC=shape['virtual_PC']","PC=shape['static_PC']"),
    ("uses[0]['PCs']==[shape['virtual_PC']]","uses[0]['PCs']==[shape['static_PC']]"),
    ('signature_kind=1,current_type_capacity','signature_kind=2,current_type_capacity'),
    ("schema='source_bound_virtual_inline_consumers_v1'","schema='source_bound_static_init_inline_consumers_v1'")],dict(V=K,F=T))

static_key_consumers,STATIC_KEY_SOURCE_INVERSE=K.H.project(virtual_consumers,[
    (row['before'],row['after'].replace('lambdaform-dmh-static-init','lambdaform-dmh-static-key').replace('source_bound_static_init_inline_consumers_v1','source_bound_static_key_inline_consumers_v1'))
    for row in STATIC_INIT_SOURCE_INVERSE['edits']],dict(V=K,F=U))
