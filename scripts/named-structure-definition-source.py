"""Separate verified named-Class definition from lazy Code/provider admission.

Policy6 permits only the exact compiler-verified ordinary bootstrap generated
Class structure. It runs the existing native definition transaction, never a
clinit or a constructor. It does not grant policy4 or provider qualification.
"""
import copy
import hashlib
import importlib.util
from pathlib import Path


def module(name):
    spec = importlib.util.spec_from_file_location('named_structure_' + name, Path(__file__).with_name(name + '.py'))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


N = module('named-generated-class-namespace-source')
V = module('verify-translation-ir')
need = N.need


def qualify(record, template, emission, raw, *, expected_loader=0, policy=6):
    """Pure source checks; callers also pin/review all coupled metadata objects."""
    need(type(expected_loader)is int and type(policy)is int and
         (expected_loader,policy)in((0,6),(1,7),(2,7)),
         'Explicit bootstrap or nonnull built-in structural definition profile required')
    need(record['definition_profile'] == N.PROFILE and record['hidden'] is False
         and record['class_data_present'] is False and record['runtime_admission_complete'] is False,
         'Unadmitted ordinary generated Class required')
    cid = record['type_id']; mirror = record['class_mirror']; source = V.Source(raw)
    sha = hashlib.sha256(raw).hexdigest()
    need(record['class_id'] == cid and record['source_sha256'] == sha
         and source.name == record['raw_class_name'] == template['name']
         and source.name.replace('/', '.') == record['runtime_class_name'] == record['defined_name']
         and mirror['type_id'] == cid and mirror['loader'] == expected_loader
         and mirror['module'] > 0 and mirror['flags'] == 0
         and record['access_domain_alias'] == cid and record['ordinary_name_has_no_hidden_suffix'] is True,
         'Exact loader/dynamic-module named identity required')
    need(int.from_bytes(raw[6:8], 'big') == mirror['major'] == template['major'] == 65
         and source.access == mirror['raw_access'] == template['access'] and not source.access & 0xa200
         and source.parent == template['superclass'] and source.interfaces == template['interfaces'],
         'Complete concrete Class header and hierarchy required')
    need(source.fields == [{k: f[k] for k in ['name', 'descriptor', 'access', 'constant_value']} for f in template['fields']]
         and [(f['name'], f['descriptor'], f['access']) for f in source.fields] ==
         [(f['name'], f['descriptor'], f['access']) for f in record['fields']], 'Full generated field inventory differs')
    need(emission['schema'] == 1 and emission['bytecode_type_verified'] is True and emission['assembly_emitted'] is True
         and emission['native_providers_linked'] is False and emission['runtime_admission_complete'] is False
         and emission['runtime_type_id'] == emission['logical_class_id'] == cid
         and emission['template_key'] == template['key'], 'Self-backend verified unlinked emission required')
    need(len(source.methods) == len(template['methods']) == len(emission['methods']) == len(record['methods']) > 0,
         'Every declared generated method must have original verified Code')
    methods, code_bytes, handlers = [], 0, 0
    for index, (original, symbolic, emitted, reserved) in enumerate(zip(source.methods, template['methods'], emission['methods'], record['methods'])):
        code = source.code(original)
        need(code is not None and original['access'] & 0x500 == 0, 'Generated Java Code required; native/abstract has another contract')
        digest = hashlib.sha256(code['bytes']).hexdigest()
        V.verify_body(symbolic['body'], code)
        for key in ['name', 'descriptor', 'access']:
            need(original[key] == symbolic[key] == emitted[key] == reserved[key], 'Generated method declaration differs')
        need(index == symbolic['ordinal'] == emitted['ordinal'] == reserved['ordinal']
             and emitted['method_uid'] == reserved['id']
             and digest == symbolic['code_sha256'] == emitted['original_code_sha256'] == reserved['code_sha256']
             and emitted['original_pcs'] == [ins['pc'] for ins in V.stream(code['bytes'])]
             and hashlib.sha256(emitted['assembly'].encode()).hexdigest() == emitted['assembly_sha256'],
             'Every original Code, PC, method ID and emitted procedure must agree')
        methods.append(dict(UID=reserved['id'], ordinal=index, name=original['name'], descriptor=original['descriptor'],
                            Code_SHA256=digest, Code_bytes=len(code['bytes']), handlers=len(code['handlers'])))
        code_bytes += len(code['bytes']); handlers += len(code['handlers'])
    need(emission['assembly'] == ''.join(m['assembly'] for m in emission['methods'])
         and hashlib.sha256(emission['assembly'].encode()).hexdigest() == emission['assembly_sha256'], 'Complete generated emission differs')
    return dict(verified=True, Source_only=True, class_id=cid, original_Class_SHA256=sha,
                name=source.name, loader=expected_loader, module=mirror['module'], policy=policy,
                bytecode_type_verification_complete=True, methods=methods, Code_bytes=code_bytes, handlers=handlers,
                field_count=len(source.fields), pending_provider_methods=copy.deepcopy(emission['pending_provider_methods']),
                Java_execution_admitted=False, class_initialization_admitted=False,
                executable_policy4_granted=False, VM_definition_executed=False, full_game_ready=False)


def admit_definition(definition, qualification):
    need(qualification['verified'] is True and
         (qualification['loader'],qualification['policy'])in((0,6),(1,7),(2,7))
         and qualification['bytecode_type_verification_complete'] is True
         and qualification['Java_execution_admitted'] is False and qualification['executable_policy4_granted'] is False,
         'Separate structural source qualification required')
    result = copy.deepcopy(definition)
    rows = [r for r in result['rows'] if r['class_id'] == qualification['class_id']]
    need(len(rows) == 1, 'One original generated definition row required')
    row = rows[0]
    need(row['policy'] == 0 and row['ordinary_generated'] is True and row['executable_admission_pending'] is True
         and row['name'] == qualification['name'] and row['defining_loader'] == qualification['loader'] and row['module'] == qualification['module']
         and row['original_Class_SHA256'] == qualification['original_Class_SHA256'] and row['definition_state_initialized'] is False,
         'Only the exact uninitialized ordinary generated row can receive its structural policy')
    row.update(policy=qualification['policy'], verified_generated_structure=True, bytecode_type_verification_complete=True,
               target_Java_initialization_admitted=False, target_Java_execution_admitted=False)
    return result


def project(previous):
    """Extend the complete policy5 service reversibly, retaining its transaction."""
    edits = [
        (' cmp DWORD PTR [r12+16],4\n je cdb_native_bootstrap_policy\n',
         ' cmp DWORD PTR [r12+16],4\n je cdb_native_bootstrap_policy\n cmp DWORD PTR [r12+16],6\n je cdb_native_bootstrap_policy\n'),
        (' cmp DWORD PTR [r12+16],4\n jne cdb_native_parents_ready\n',
         ' cmp DWORD PTR [r12+16],4\n je cdb_verified_named_parents\n cmp DWORD PTR [r12+16],6\n jne cdb_native_parents_ready\ncdb_verified_named_parents:\n'),
        (' cmp DWORD PTR [r12+16],4\n jne cdb_bd_gap\n',
         ' cmp DWORD PTR [r12+16],4\n je cdb_verified_dependency_row\n cmp DWORD PTR [r12+16],6\n jne cdb_bd_gap\ncdb_verified_dependency_row:\n'),
    ]
    need(previous.endswith('END\n') and 'boom_class_define_bootstrap_acquire PROC' in previous,
         'Complete prior bootstrap-class definition service required')
    text = previous
    for before, after in edits:
        need(text.count(before) == 1, 'Exact independently qualified native policy boundary required')
        text = text.replace(before, after, 1)
    proof = dict(verified=True, Source_only=True, edits=[dict(before=a, after=b) for a, b in edits],
                 previous_SHA256=hashlib.sha256(previous.encode()).hexdigest(), projected_SHA256=hashlib.sha256(text.encode()).hexdigest(),
                 policy6_rows_admitted=0, policy4_semantics_unchanged=True, transaction_and_context_guards_retained=True,
                 class_initialization_requested=False, Java_execution_admitted=False)
    need(restore(text, proof) == previous, 'Whole previous definition service must be restored exactly')
    return text, proof


def restore(text, proof):
    for edit in reversed(proof['edits']):
        need(text.count(edit['after']) == 1, 'Exact policy6 inverse site required')
        text = text.replace(edit['after'], edit['before'], 1)
    need(hashlib.sha256(text.encode()).hexdigest() == proof['previous_SHA256'], 'Complete previous service Source differs')
    return text
