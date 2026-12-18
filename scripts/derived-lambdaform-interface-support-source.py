"""Bind source-checked DMH interface definitions to MASM support.

The generated class and initializer remain compiler output. This module
supplies class metadata, canonical signature keys and the ordinary virtual
dispatcher used by DirectMethodHandle.checkReceiver.
"""
import hashlib
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name.replace('-', '_'),
                                                 Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = _load('derived-lambdaform-interface-source')
B = _load('derived-hidden-support-source')
H = _load('normal-lambda-initializer-source')
L = _load('derived-lambdaform-leaf-context-source')
require, read, checked = F.require, F.N.read, F.N.checked

# Both calls can return a pending exception without setting Context.kind.
project, CONTEXT_INVERSE = H.project(L.project, [
    (r'derived_class_literal\d+|m\d+',
     r'derived_class_literal\d+|derived_interface_\d+_\d+|derived_check_receiver_\d+|m\d+')], {})


def _checked_slot(slot, reserved, proof, bspc, linked, receiver):
    typ = reserved['type_id']
    actual = read(slot['emission'])
    require(actual == read(slot['canonical_emission']) and actual['bytecode_type_verified']
            and actual['assembly_emitted'] and not actual['pending_provider_methods']
            and actual['definition'] == slot['definition'] and actual['bindings'] == slot['bindings']
            and actual['runtime_type_id'] == typ == slot['definition']['runtime_type_id']
            and actual['assembly'] == checked(slot['assembly']).read_text(encoding='utf8')
            and actual['assembly_sha256'] == slot['assembly']['digest']['sha256'],
            'Compiler emission or definition identity differs')
    require(len(slot['methods']) == len(actual['methods']) == len(reserved['methods']) == 2
            and reserved['class_file'] == proof['class_file']
            and reserved['source_sha256'] == proof['class_file']['digest']['sha256'],
            'Expected exact captured class and two functions')
    for i, kind in enumerate(('entry', 'initializer')):
        emitted, original, method = actual['methods'][i], reserved['methods'][i], slot['methods'][i]
        require(emitted['ordinal'] == method['ordinal'] == i
                and emitted['method_uid'] == original['id'] == method['method_uid']
                and emitted['original_code_sha256'] == method['code_sha256']
                == original['code_sha256'] == proof[kind + '_Code_SHA256']
                and emitted['original_pcs'] == method['original_PC_sequence']
                == [op['pc'] for op in proof['original_' + kind + '_program']]
                and emitted['reference_maps'] == method['reference_maps']
                and emitted['clinit_uses_body_entry'] == bool(i)
                and all(method[k] == emitted[k] == original[k] for k in ('name', 'descriptor', 'access')),
                'Original method, PC or reference map differs')
    shape = F.entry_shape(slot['methods'][0]['descriptor'], proof['original_entry_program'])
    require(shape == proof['shape'] and len(slot['call_sites']) == 1
            and slot['ordinary_virtual_calls'] == [receiver], 'Unqualified call site')
    site = slot['call_sites'][0]
    model = site['key_model']
    cp = proof['interface_constant']
    require(F.bind_key(model, bspc, shape, linked) == model
            and model['caller']['id'] == typ and model['constant'] == cp == site['constant']
            and model['caller']['origin']['sha256'] == reserved['source_sha256']
            and model['label'] == site['label'] == f'boom_derived_interface_{typ}_{cp}'
            and model['key_symbol'] == site['key_symbol'] == f'boom_mhn_sigpoly_key_{typ}_{cp}_184'
            and site['signature_kind'] == 4 and site['entry_point'] == F.HANDLER
            and site['occurrences'] == [dict(method_ordinal=0, PC=shape['interface_PC'], opcode=184)],
            'Wrong key identity or occurrence')
    use, = model['original_selected_uses']
    require(use['UID'] == reserved['methods'][0]['id'] and use['PCs'] == [shape['interface_PC']]
            and use['code_sha256'] == proof['entry_Code_SHA256'], 'Different static call')
    bindings = {item['constant']: item for item in slot['bindings']}
    require(len(bindings) == len(slot['bindings']) == 6, 'Expected six CP bindings')
    for key in ('internal', 'classdata'):
        m, b = proof[key + '_member'], bindings[proof[key + '_constant']]
        require(b['kind'] == 'NormalStatic' and b['holder'] == m['class_id']
                and b['method_uid'] == m['method'] and b['declared_slot'] == m['declared_slot']
                and b['code_sha256'] == m['code_sha256'], 'Different static helper')
    call = bindings[proof['receiver_constant']]
    require(call['kind'] == 'NormalVirtual' and read(call['source_proof']) == receiver
            and call['label'] == receiver['label'] and call['holder'] == receiver['symbolic_owner']
            and call['declaration_uid'] == receiver['declaration_uid']
            and call['declared_slot'] == proof['receiver_member']['declared_slot'],
            'Wrong checkReceiver table')
    intrinsic = bindings[cp]
    desc = model['original_native_declaration']
    require(intrinsic['kind'] == 'StaticInterfaceSignaturePolymorphic'
            and intrinsic['label'] == site['label'] and intrinsic['declaration_uid'] == desc['UID']
            and intrinsic['holder'] == desc['holder'] and intrinsic['declared_slot'] == desc['slot']
            and read(read(intrinsic['source_proof'])['full_source_key']) == model,
            'Wrong static intrinsic provenance')
    literal = f'boom_derived_class_literal{typ}'
    static = f'boom_s{typ}_0'
    body = 'boom_m' + str(reserved['methods'][1]['id']) + '_body'
    require(bindings[proof['self_class_constant']] == dict(kind='ClassLiteral', represented_type=typ,
            class_type=4484, label=literal, constant=proof['self_class_constant'])
            and bindings[proof['static_field_constant']] == dict(kind='OwnStaticField', declared_slot=0,
            field_id=reserved['static_field']['id'], constant=proof['static_field_constant'])
            and slot['static_symbol'] == static and slot['class_literal_symbol'] == literal
            and slot['initializer_body'] == body, 'Wrong ClassData support')
    return dict(type_id=typ, source_sha=reserved['source_sha256'], invoke=slot['methods'][0],
                clinit=slot['methods'][1], static=static, literal=literal, init_body=body,
                sites=[site], site_service=F.HANDLER)


def _key(site):
    key = site['key_model']
    return key, bytes.fromhex(key['canonical_BSGN_hex'])


def _renderer(rows):
    # Keep the original layout, failure bank, ClassData storage and wrappers.
    # Adapt only the signature profile and the pending-exception checks.
    return H.project(B.definition_assembly, [
        ("    slots = _validated_slots(namespace, compiler_slots, compilation_profile=compilation_profile)",
         "    slots = checked_rows"),
        ("if compilation_profile == 'lambdaform-dmh-special':\n        symbols.discard",
         "if compilation_profile == profile:\n        symbols.discard"),
        ("if compilation_profile == 'lambdaform-dmh-special':\n        _require(all(root_symbol != site['key_symbol']",
         "if compilation_profile == profile:\n        _require(all(root_symbol != site['key_symbol']"),
        ("if compilation_profile == 'lambdaform-dmh-special':\n                key, raw_key = _special_key(site)",
         "if compilation_profile == profile:\n                key, raw_key = interface_key(site)"),
        (" mov rbx,rcx\n lea rcx,boom_class4591",
         """ mov rbx,rcx
 test rbx,rbx
 jz boom_derived_initialize{typ}_null
 cmp DWORD PTR [rbx],0
 jne boom_derived_initialize{typ}_done
 cmp QWORD PTR [rbx+16],0
 jne boom_derived_initialize{typ}_done
 lea rcx,boom_class4591"""),
        (" jnz boom_derived_initialize{typ}_done\n mov QWORD PTR [rsp+32],0",
         """ jnz boom_derived_initialize{typ}_return
 cmp DWORD PTR [rbx],0
 jne boom_derived_initialize{typ}_done
 cmp QWORD PTR [rbx+16],0
 jne boom_derived_initialize{typ}_done
 mov QWORD PTR [rsp+32],0"""),
        (" mov eax,DWORD PTR [rbx]\n add rsp,48",
         """ mov eax,DWORD PTR [rbx]
 test eax,eax
 jnz boom_derived_initialize{typ}_return
 cmp QWORD PTR [rbx+16],0
 setne al
 jmp boom_derived_initialize{typ}_return
boom_derived_initialize{typ}_null:
 mov eax,1
boom_derived_initialize{typ}_return:
 add rsp,48""")], dict(checked_rows=rows, profile=F.PROFILE, interface_key=_key))


def assembly(sources, namespace, carrier, bspc, linked, selection_ref):
    proof = read(namespace['definition_source'])
    require(namespace['definition_profile'] == carrier['profile'] == F.PROFILE
            and carrier['actual_parent'] == namespace['parent']
            and read(carrier['namespace']) == namespace
            and proof == F.qualify(sources, namespace['parent'], namespace['capture'])
            and namespace['type_capacity'] == bspc['type_capacity'],
            'Original captured definition or namespace differs')
    base = namespace['old_type_capacity']
    label = f'boom_derived_check_receiver_{base}'
    receiver = dict(F.receiver_dispatch(read(selection_ref), proof, label),
                    actual_build=namespace['parent'], selection=selection_ref)
    rows = [_checked_slot(slot, original, proof, bspc, linked, receiver)
            for slot, original in zip(carrier['slots'], namespace['slots'], strict=True)]
    root, = namespace['new_failure_root_spans']
    require(rows and root['count'] == 2 * len(rows) and
            [r['type_id'] for r in rows] == list(range(base, namespace['type_capacity'])),
            'Complete disjoint hidden identities required')
    render, inverse = _renderer(rows)
    support = render(namespace, carrier, bspc['source_epoch'], bspc['namespace_token'],
                     root['symbol'], compilation_profile=F.PROFILE)
    table, holder = receiver['table_symbol'], 'boom_t' + str(receiver['symbolic_owner'])
    require(support.endswith('END\n'), 'Complete assembly required')
    support = support[:-4] + f'''EXTERN boom_batch_virtual_invoke:PROC
EXTERN {table}:BYTE
EXTERN {holder}:BYTE
.const
ALIGN 8
interface_receiver_constraints QWORD OFFSET {holder},OFFSET {holder}
.code
PUBLIC {label}
{label} PROC FRAME
 .endprolog
 lea r8,{table}
 lea r9,interface_receiver_constraints
 jmp boom_batch_virtual_invoke
{label} ENDP
END
'''
    return support, dict(renderer=inverse, context=CONTEXT_INVERSE, receiver=receiver,
                         sha256=hashlib.sha256(support.encode()).hexdigest())
