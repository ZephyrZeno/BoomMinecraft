"""Review both call formats against one final type table and the original PCs."""
import copy
import hashlib
import importlib.util
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location('lookup_signature_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


STATIC = load('derived-lambdaform-static-reference-support-source')
SPREAD = load('derived-lambdaform-spread-integration-source')
REBASE = load('derived-signature-rebase-source')
K, F, require = STATIC.K, STATIC.F, STATIC.require


def final_key(local, candidate, table):
    """Capacity is the only logical field changed by the static table extension."""
    before = K.validate_model(local)
    after = K.validate_model(candidate)
    expected = dict(local, type_capacity=table['type_capacity'], canonical_BSGN_hex=after.hex(),
                    canonical_BSGN_SHA256=hashlib.sha256(after).hexdigest())
    require(expected == candidate and before[:48] == after[:48] and before[52:] == after[52:]
            and local['type_capacity'] < table['type_capacity']
            and all(table['canonical_type_ids'][key] == value for key, value in local['canonical_type_ids'].items())
            and all(local[k] == table[k] for k in ('source_epoch', 'namespace_token')),
            'Final key must retain every source, argument, result and namespace identity')
    return after


def _static(namespace, carrier, proof, support, table, sorts, text):
    blob = F.N.checked(namespace['class_file']).read_bytes()
    source = F.C.I.Source(blob)
    shape = F.checked_code(source)
    require(source.name == 'java/lang/invoke/LambdaForm$DMH' and proof['schema'] == F.SCHEMA
            and proof['class_file'] == namespace['class_file'] and shape == proof['entry_shape']
            and namespace['definition_profile'] == F.PROFILE and len(carrier['slots']) == len(namespace['slots']),
            'Original static reference Class and executable declaration required')
    ids = table['canonical_type_ids']
    parameters, result = F.C.P.signature(shape['target_descriptor'])
    names = {F.OBJECT: 'Object', 'Ljava/lang/invoke/MemberName;': 'MemberName', **{p: p for p in 'IJFD'}}
    expected = [ids[names[k]] for k in parameters]
    require(result == F.OBJECT and expected[-1] == ids['MemberName'] and sorts[ids['Object']] == 1,
            'Original reference result and MemberName control required')
    updated = copy.deepcopy(carrier)
    keys = support['final_key_models']
    used, rows = set(), []
    for compiled, reserved in zip(updated['slots'], namespace['slots']):
        cid = reserved['type_id']
        require(compiled['definition']['runtime_type_id'] == cid and sorts[cid] == 1
                and len(compiled['call_sites']) == 1 and reserved['static_reference_source'] == namespace['definition_source'],
                'Complete original static caller required')
        site = compiled['call_sites'][0]
        name = site['key_symbol']
        require(name not in used and name in keys and name == site['key_model']['key_symbol'],
                'One complete signature per static caller required')
        packet = final_key(site['key_model'], keys[name], table)
        require(keys[name]['caller']['id'] == cid and keys[name]['full_parameter_type_IDs'] == expected
                and keys[name]['full_return_type_ID'] == ids['Object']
                and text.count(STATIC.B._byte_lines(name, packet)) == 1,
                'Generated static support must contain the exact final packet once')
        values = dict(signature_kind=2, source_opcode=184, caller_type_id=cid, entry_point=K.HANDLER,
            invocation_descriptor=shape['target_descriptor'], raw_parameter_type_ids=expected,
            user_parameter_type_ids=expected[:-1], return_type_id=ids['Object'], raw_argument_count=len(expected),
            user_argument_count=len(expected)-1, original_declaration_uid=46748, constant=proof['static_constant'],
            occurrences=[dict(method_ordinal=0, PC=shape['static_PC'], opcode=184)])
        require(all(site.get(k) == v for k, v in values.items()), 'Static source PC or raw arguments differ')
        site['key_model'] = copy.deepcopy(keys[name])
        used.add(name)
        rows.append(dict(caller=cid, CP=site['constant'], signature_kind=2, full_parameter_type_IDs=expected,
            full_return_type_ID=ids['Object'], original_call_PCs=site['occurrences'], complete_BSGN=True,
            raw_key_SHA256=hashlib.sha256(packet).hexdigest(), result_is_GC_reference=True))
    require(used == set(keys), 'All final static key records must have one original caller')
    return updated, rows


def review(io, namespace_ref, carrier_ref, support_ref, table):
    namespace, carrier, support = map(io.read, (namespace_ref, carrier_ref, support_ref))
    proof = io.read(namespace['definition_source'])
    require(support['verified'] and support['source'] == namespace['definition_source']
            and proof['verified'] and proof['target_build'] == namespace['parent'] == carrier['actual_parent']
            and carrier['raw_Classfile'] == proof['class_file'] == namespace['class_file']
            and carrier['namespace'] == support['namespace'] == namespace_ref and support['compiler_slots'] == carrier_ref,
            'Actual target, carrier, declaration and support must be bound together')
    text = io.checked(support['assembly']).read_text('utf8')
    sorts = io.checked(table['type_sort_table']).read_bytes()
    REBASE._pool(table, sorts)
    if proof['schema'] == F.SCHEMA:
        return _static(namespace, carrier, proof, support, table, sorts, text)
    require(proof['schema'] == SPREAD.F.SCHEMA and namespace['definition_profile'] == SPREAD.F.PROFILE,
            'Only source-qualified reference static or spread callers are accepted')
    rows = SPREAD.review_sites(proof['entry_shape'], carrier, namespace, table, sorts, text)
    return carrier, rows
