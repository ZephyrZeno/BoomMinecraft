"""Source-bound static linkToSpecial keys and raw-argv tail wrappers.

The original native declaration is provenance. Resolution, ordinary REF7 or
constructor authorization, roots and calls stay in the existing signature
bridge and typed Special backend. This module never publishes a live record.
"""
import hashlib
import re
import struct

HANDLER = 'boom_mhn_intrinsic_signature_invoke'
SCHEMA = 'source_bound_link_special_signature_v1'


def require(value, message):
    if not value:
        raise ValueError(message)


def symbol(value):
    require(isinstance(value, str) and re.fullmatch(r'boom_[A-Za-z_0-9]+', value),
            'Safe source symbol required')
    return value


def project_site(caller, raw_class, method_handle, raw_handle, constant, opcode,
                 selected_methods, bspc, sorts, *, sigpoly_api, ir_api, frame_api,
                 split_descriptor, resolve_type, canonicalize):
    """Retain the original CP/Code/annotation proof, then restrict this seam.

    User slots include the existing receiver. The final MemberName is control;
    the original static CP adds no implicit MethodHandle receiver. canonicalize
    must be bound to an independently verified production BSGN implementation.
    """
    model = sigpoly_api.project_site(caller, raw_class, method_handle, raw_handle,
        constant, opcode, selected_methods, bspc, sorts, ir_api=ir_api,
        frame_api=frame_api, split_descriptor=split_descriptor,
        resolve_type=resolve_type, canonicalize=canonicalize)
    require(model['name'] == 'linkToSpecial' and model['opcode'] == 184 and
            model['intrinsic_kind'] == 3 and model['original_native_declaration']['Code'] is None,
            'Only original static signature-polymorphic linkToSpecial is supported')
    ids = bspc['canonical_type_ids']
    full = model['full_parameter_type_IDs']
    require(type(caller['id']) is int and 0 <= caller['id'] < bspc['type_capacity'],
            'Caller Type ID outside current fixed namespace')
    require(len(full) >= 2 and full[0] == ids['Object'] and full[-1] == ids['MemberName'],
            'Exact Object receiver and trailing MemberName control required')
    user = full[:-1]
    require(len(user) <= 31 and all(i in (ids['Object'], ids['I']) for i in user) and
            model['full_return_type_ID'] in (ids['Object'], ids['I'], ids['V']),
            'Special seam supports exact Object/int user slots to Object, int or void')
    model.update(schema=SCHEMA, type_capacity=bspc['type_capacity'],
        canonical_type_ids={name: ids[name] for name in ('Object', 'I', 'V', 'MemberName')},
        source_opcode=184, signature_kind=3, key_symbol=model['signature_symbol'],
        user_parameter_type_IDs=user, user_argument_count=len(user), raw_argument_count=len(full),
        implicit_MethodHandle_receiver=False, first_user_is_existing_receiver=True,
        original_trailing_MemberName_is_control=True, target_RMN_not_known_from_source_call=True,
        new_key_does_not_publish_record=True, no_new_Pool_or_root_bank=True)
    validate_model(model)
    return model


def validate_model(model):
    """Keep serialized keys bound to the proved full source signature."""
    require(model['schema'] == SCHEMA and model['domain'] == 'intrinsic_signature_query' and
            model['name'] == 'linkToSpecial' and model['opcode'] == model['source_opcode'] == 184 and
            model['intrinsic_kind'] == model['signature_kind'] == 3 and model['handler'] == HANDLER,
            'Source-bound static Special contract required')
    require(model['implicit_MethodHandle_receiver'] is False and model['first_user_is_existing_receiver'] is True and
            model['original_trailing_MemberName_is_control'] is True,
            'Existing receiver/control contract required')
    ids = model['canonical_type_ids']; full = model['full_parameter_type_IDs']; user = full[:-1]
    require(2 <= len(full) <= 32 and full[0] == ids['Object'] and full[-1] == ids['MemberName'] and
            all(i in (ids['Object'], ids['I']) for i in user) and
            model['full_return_type_ID'] in (ids['Object'], ids['I'], ids['V']),
            'Exact Object/int receiver/user and Object/int/void return signature required')
    require(model['user_parameter_type_IDs'] == user and model['user_argument_count'] == len(user) and
            model['raw_argument_count'] == len(full), 'Source raw/user argument population differs')
    cap = model['type_capacity']
    require(type(cap) is int and all(type(i) is int and 0 <= i < cap for i in (*full, model['full_return_type_ID'])) and
            type(model['caller']['id']) is int and 0 <= model['caller']['id'] < cap,
            'Source Type IDs outside current namespace')
    raw = bytes.fromhex(model['canonical_BSGN_hex'])
    require(len(raw) == 64+4*len(full), 'Complete source BSGN span required')
    header = struct.unpack_from('<8I2Q2IQ', raw)
    require(header == (0x4e475342,1,64,len(raw),3,len(full),len(full),model['full_return_type_ID'],
            model['source_epoch'],model['namespace_token'],cap,1,0),
            'Source BSGN header/return/epoch/namespace differs')
    require(list(struct.unpack_from('<'+'I'*len(full),raw,64)) == full and
            model['canonical_parameter_type_IDs'] == full and
            model['canonical_return_type_ID'] == model['full_return_type_ID'] and
            hashlib.sha256(raw).hexdigest() == model['canonical_BSGN_SHA256'],
            'Source BSGN exact parameters or digest differ')
    require(model['key_symbol'] == model['signature_symbol'], 'Key source symbol differs')
    for name in ('label','signature_symbol'):
        symbol(model[name])
    return raw


def key_assembly(models):
    """Only readonly full keys. No frontend pool, oop or cache record."""
    require(models and len({m['label'] for m in models}) == len(models) and
            len({m['signature_symbol'] for m in models}) == len(models),
            'Unique nonempty Special site/key list required')
    text = ['option casemap:none', '.const']
    for model in models:
        raw = validate_model(model); key = symbol(model['signature_symbol'])
        text += ['ALIGN 8','PUBLIC '+key,key+' LABEL BYTE']
        text += [' BYTE '+','.join(map(str,raw[i:i+16])) for i in range(0,len(raw),16)]
    return '\n'.join(text+['END',''])


def wrapper_assembly(model, *, sigpoly_api):
    """Use the original generic wrapper unchanged; its pool argument is unused."""
    validate_model(model)
    text, imports = sigpoly_api.wrapper_assembly(model,pool_symbol='boom_mhn_invoke_exact_pool')
    require(sorted(imports) == sorted([model['signature_symbol'],HANDLER]),
            'Special wrapper must only import the full key and signature bridge')
    return text, imports


def batch_assembly(models, *, sigpoly_api):
    """Combine exact wrapper bodies with their locally defined readonly keys."""
    data = key_assembly(models); bodies=[];inverses=[]
    for model in models:
        original, imports = wrapper_assembly(model,sigpoly_api=sigpoly_api)
        head, separator, body = original.partition('.code\n')
        require(separator and body.endswith('END\n'), 'Complete original wrapper required')
        body = body[:-4];bodies.append(body)
        inverses.append(dict(label=model['label'],original_header=head,
            original_wrapper_SHA256=hashlib.sha256(original.encode()).hexdigest(),
            body_SHA256=hashlib.sha256(body.encode()).hexdigest(),
            complete_original_source_inverse_equal=head+'.code\n'+body+'END\n' == original))
    text = 'option casemap:none\nEXTERN '+HANDLER+':PROC\n'
    text += data.removeprefix('option casemap:none\n')[:-4]
    text += ''.join('PUBLIC '+model['label']+'\n'for model in models)+'.code\n'+''.join(bodies)+'END\n'
    return text,dict(all_original_wrapper_bodies_byte_exact=True,readonly_full_keys_only=True,
        only_header_adaptation='deduplicated bridge EXTERN; local key EXTERN removed',source_inverses=inverses)
