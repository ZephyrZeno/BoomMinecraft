"""Validate compiled InjectedInvoker requests against their actual Java Code.

These MHSI64 mode-1 records request invokeExact at run time. They are not stored
BSGN keys and must not be counted as additional canonicalizer consumers. This
build-time checker neither defines a Class nor executes a game method.
"""
from pathlib import Path
import hashlib
import importlib.util
import json
import re


def module(name, file):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(file))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def require(value, message):
    if not value:
        raise ValueError(message)


A = module('injected_sites_original_io', 'original-source-delta.py')
I = module('injected_sites_original_ir', 'verify-translation-ir.py')
R = module('injected_sites_descriptors', 'normal-methods-source.py')
B = module('injected_sites_packets', 'derived-signature-rebase-source.py')


def validate(namespace, carrier, assembly, bspc, sorts, type_ids, *, namespace_ref):
    require(carrier['namespace'] == namespace_ref, 'Explicit namespace identity differs')
    A.checked(namespace_ref)
    require(carrier['actual_parent'] == namespace['parent']
            and carrier['raw_Classfile'] == namespace['class_file'], 'Original captured input differs')
    require(len(carrier['slots']) == len(namespace['slots']) > 0, 'Every reserved identity requires real compiler output')
    require(isinstance(assembly, str) and assembly.isascii(), 'Actual ASCII definition assembly required')
    require(len(sorts) == bspc['type_capacity'] == namespace['type_capacity'], 'Current complete BSPC sort domain required')
    raw = I.Source(A.checked(namespace['class_file']).read_bytes())
    require(raw.name == 'InjectedInvoker' and not raw.fields
            and all(m['access'] & 8 and m['name'] not in ('<init>', '<clinit>') for m in raw.methods),
            'Static, fieldless original InjectedInvoker required')
    required = {'Ljava/lang/Object;', 'Ljava/lang/invoke/MethodHandle;', '[Ljava/lang/Object;'}
    require(set(type_ids) == required and len(set(type_ids.values())) == len(required)
            and all(type(v) is int and 0 <= v < len(sorts) and sorts[v] == 1 for v in type_ids.values()),
            'Exact distinct reference types; array erasure is forbidden')
    expected = {}
    codes = []
    for ordinal, method in enumerate(raw.methods):
        code = raw.code(method)
        require(code is not None, 'Real Java Code required')
        codes.append(code['bytes'])
        for op in I.stream(code['bytes']):
            if op['opcode'] != 182:
                continue
            cp = op['operand']['Constant']; member = raw.member(cp)
            require(member['owner'] == 'java/lang/invoke/MethodHandle' and member['name'] == 'invokeExact',
                    'Only original signature-polymorphic invocation admitted')
            item = expected.setdefault(cp, dict(descriptor=member['descriptor'], occurrences=[]))
            require(item['descriptor'] == member['descriptor'], 'Unique original CP invocation descriptor')
            item['occurrences'].append(dict(method_ordinal=ordinal, PC=op['pc'], opcode=182))
    require(expected, 'At least one original Exact invocation required')
    rows = []; inputs = [namespace['class_file']]
    for compiled, reserved in zip(carrier['slots'], namespace['slots']):
        cid = reserved['type_id']; definition = compiled['definition']
        require(definition['runtime_type_id'] == cid and not definition['fields']
                and not reserved['fields'] and reserved['initializer'] is None
                and definition['methods'] == [m['id'] for m in reserved['methods']], 'Exact independent NoWork Class identity')
        require(len(compiled['methods']) == len(reserved['methods']) == len(raw.methods), 'All original methods required')
        for ordinal, (declared, emitted, method, code) in enumerate(zip(reserved['methods'], compiled['methods'], raw.methods, codes)):
            digest = hashlib.sha256(code).hexdigest()
            require((declared['id'], ordinal, method['name'], method['descriptor'], method['access'], len(code), digest) ==
                    (emitted['method_uid'], emitted['ordinal'], emitted['name'], emitted['descriptor'], emitted['access'],
                     emitted['code_length'], emitted['code_sha256']), 'Original method identity and Code SHA required')
        arrays = compiled['retained_arrays']
        require(len(arrays) == 1, 'One Source-qualified retained Object[] required')
        array = arrays[0]; proof = json.loads(A.checked(array['source_proof']).read_bytes()); inputs.append(array['source_proof'])
        source = [r for r in proof['retained_arrays'] if r['descriptor'] == '[Ljava/lang/Object;']
        require(proof['verified'] and len(source) == 1 and array['descriptor'] == '[Ljava/lang/Object;'
                and source[0]['runtime_type_id'] == array['runtime_type_id'] == type_ids['[Ljava/lang/Object;']
                and source[0]['component_type_id'] == array['component_type_id'] == type_ids['Ljava/lang/Object;']
                and source[0]['reference_array'] and source[0]['dimensions'] == 1, 'Original array identity and component required')
        sites = compiled['call_sites']
        require(len(sites) == len(expected) and {s['constant'] for s in sites} == set(expected), 'Every actual CP call exactly once')
        for site in sites:
            cp = site['constant']; original = expected[cp]
            args, result = R.descriptor_types(original['descriptor'])
            require(all(d in type_ids for d in args + [result]), 'Original invocation descriptor types required')
            ids = [type_ids[d] for d in args]; ret = type_ids[result]
            require(site['mode'] == 1 and site['caller_type_id'] == cid and site['source_opcode'] == 182
                    and site['invocation_descriptor'] == original['descriptor'] and site['occurrences'] == original['occurrences']
                    and site['user_parameter_type_ids'] == ids and site['user_argument_count'] == len(ids)
                    and site['raw_parameter_type_ids'] == [type_ids['Ljava/lang/invoke/MethodHandle;'], *ids]
                    and site['raw_argument_count'] == len(ids) + 1 and site['return_type_id'] == ret
                    and site['entry_point'] == 'boom_mhn_invoke_exact_external'
                    and site['label'] == f'boom_batch_call_{cid}_{cp}_182', 'Exact mode, PC and complete typed vectors required')
            label = f'boom_derived_sigpoly_site_{cid}_{cp}'
            data = (f'{label} DWORD 04953484Dh,1,64,1\n DWORD {len(ids)},{ret},{cid},{cp}\n'
                    f' QWORD OFFSET boom_derived_sigpoly_types_{cid}_{cp}\n'
                    f' QWORD {bspc["source_epoch"]},{bspc["namespace_token"]},0\n')
            vector = f'boom_derived_sigpoly_types_{cid}_{cp} DWORD ' + ','.join(map(str, ids)) + '\n'
            require(assembly.count(data) == assembly.count(vector) == 1, 'Compiler request and actual assembly differ')
            rows.append(dict(caller=cid, CP=cp, descriptor=original['descriptor'], original_occurrences=original['occurrences']))
    actual_sites = re.findall(r'^boom_derived_sigpoly_site_(\d+)_(\d+) DWORD ', assembly, re.M)
    require([(int(cid), int(cp)) for cid, cp in actual_sites] == [(r['caller'], r['CP']) for r in rows],
            'All actual request records must be accounted for in compiler order')
    require(not any(data[:4] == b'BSGN' for data, _ in B._blocks(assembly.encode()).values())
            and '04E475342H' not in assembly.upper(), 'Raw requests must not introduce stored complete BSGN keys')
    for ref in inputs:
        A.checked(ref)
    return dict(verified=True, sites=len(rows), requests=rows, new_complete_ABI1_records=0,
                new_complete_ABI2_records=0, original_Code_and_PC_checked=True, exact_array_identity_checked=True,
                inputs=inputs, Source_only=True, runtime_Class_definition_or_method_execution_proven=False)
