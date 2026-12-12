"""Couple one original static-long template to the complete actual image.

The single-Class namespace remains authoritative. Group-aware writers receive
one exact source view; it is not relabelled as a published batch or live Class.
"""
import copy
import hashlib
import importlib.util
from pathlib import Path
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('static_long_image_original', 'derived-lambdaform-static-long-source.py')
K = load('static_long_image_key', 'method-handle-link-static-long-source.py')
SUPPORT = load('static_long_image_support', 'derived-lambdaform-static-long-support-source.py')
MIX = load('static_long_image_named_ledger', 'derived-lambdaform-reference-projection-source.py')
BASE = load('static_long_image_writers', 'generated-hidden-batch-coupling-source.py')
R = load('static_long_image_dimensions', 'hidden-reference-integration-source.py')
M, HDR, CP, Q, FRAMES, ROOTS = BASE.M, BASE.HDR, BASE.CP, BASE.Q, BASE.FRAMES, BASE.ROOTS
H, require = F.H, F.require


def clone(function, **values):
    result = types.FunctionType(function.__code__, dict(function.__globals__, **values),
        function.__name__, function.__defaults__, function.__closure__)
    result.__kwdefaults__ = function.__kwdefaults__
    return result


def original(namespace):
    proof = F.N.read(namespace['definition_source'])
    raw = F.C.I.Source(F.N.checked(proof['class_file']).read_bytes())
    require(proof['verified'] and proof['schema'] == F.SCHEMA and
            raw.name == 'java/lang/invoke/LambdaForm$DMH' and
            proof['entry_shape'] == F.checked_code(raw) and
            namespace['class_file'] == proof['class_file'] and
            namespace['definition_profile'] == F.PROFILE,
            'Whole original static-long Class and dataflow required')
    for slot in namespace['slots']:
        require(slot['static_long_source'] == namespace['definition_source'] and
                slot['class_file'] == proof['class_file'] and
                slot['source_sha256'] == proof['class_file']['digest']['sha256'] and
                len(slot['methods']) == len(raw.methods), 'Exact per-definition original Class source required')
        for reserved, method in zip(slot['methods'], raw.methods):
            code = raw.code(method)['bytes']
            require(all(reserved[name] == method[name] for name in ('name', 'descriptor', 'access')) and
                    reserved['code_length'] == len(code) and
                    reserved['code_sha256'] == hashlib.sha256(code).hexdigest(),
                    'Every original entry/initializer declaration and Code must match')
    return proof, raw


def partition(namespace):
    require('batch_groups' not in namespace and not namespace.get('batch_only'),
            'A single original static-long source must not inherit earlier batch descriptors')
    original(namespace)
    slots = namespace['slots']
    require(slots and [row['type_id'] for row in slots] ==
            list(range(namespace['old_type_capacity'], namespace['type_capacity'])) and
            [method['id'] for row in slots for method in row['methods']] ==
            list(range(namespace['old_method_capacity'], namespace['method_capacity'])) and
            [row['static_field']['id'] for row in slots] ==
            list(range(namespace['old_field_capacity'], namespace['field_capacity'])),
            'Complete contiguous static-long Class, method and field suffix required')
    index = len(namespace['templates']) - 1
    require(all(row['template_index'] == index for row in slots) and
            namespace['templates'][index]['class_file'] == namespace['class_file'] and
            namespace['new_failure_root_spans'] == [dict(
                symbol='boom_hidden_definition_roots_template'+str(index), count=2*len(slots))],
            'One exact original template and disjoint complete ClassData/failure span required')
    return [dict(template_index=index, class_file=copy.deepcopy(namespace['class_file']),
                 slots=copy.deepcopy(slots))]


def validate(sources, old, namespace):
    proof, raw = original(namespace)
    require(F.qualify(sources, namespace['parent'], namespace['capture']) == proof,
            'Complete actual original observation qualification must replay')
    binding = namespace['native_capacity_binding']
    require(binding['verified'] and binding['namespace'] == namespace['old_namespace'] and
            binding['actual_build'] == namespace['parent'] and
            binding['installed_templates'] == len(old['templates']) and
            binding['installed_slots'] == len(old['all_slots']), 'Exact actual native capacity binding required')
    reserve, inverse = H.project(F.L.reserve,
        [("len(old['templates'])<64", "len(old['templates'])<NATIVE_TEMPLATE_LIMIT")],
        dict(qualify=F.qualify, PROFILE=F.PROFILE, NATIVE_TEMPLATE_LIMIT=binding['template_limit'],
             M=types.SimpleNamespace(occupancy=MIX.mixed_occupancy)))
    expected = reserve(sources, namespace['parent'], namespace['old_namespace'], namespace['capture'],
        namespace['definition_source'], namespace['metadata_context'], capacity=len(namespace['slots']))
    expected.pop('batch_groups', None)
    expected.pop('batch_only', None)
    for row in expected['slots']:
        row['static_long_source'] = row.pop('leaf_integer_getter_source')
    expected['templates'][-1]['static_long_source'] = expected['templates'][-1].pop('leaf_integer_getter_source')
    expected.update(scope='Original static long entry after the complete current namespace',
        native_capacity_binding=binding, native_capacity_reservation_Source_inverse=inverse,
        named_additions=[], new_named_classes=0, new_named_methods=0, new_named_fields=0)
    require(expected == namespace and namespace['all_named_additions'] == old['all_named_additions'],
            'Whole exact original mixed reservation and all named Classes must replay')
    partition(namespace)
    refs = [namespace[key] for key in ('capture', 'class_file', 'definition_source',
                                      'metadata_context', 'old_namespace', 'parent')]
    refs += binding['inputs']
    return {namespace['class_file']['digest']['sha256']:
            (F.N.checked(namespace['class_file']).read_bytes(), raw, F.F.original_methods(
                F.N.checked(namespace['class_file']).read_bytes())[1])}, refs


_plan, PLAN_SOURCE_INVERSE = H.project(R.plan,
    [("['invoke', '<clinit>']", "['invokeStatic', '<clinit>']")], {})


def plan(*args, **kwargs):
    original(args[1])
    return _plan(*args, **kwargs)


project_members = clone(BASE.project_members, partition=partition)
append_constant_pool = clone(BASE.append_constant_pool, partition=partition)
project_roots = clone(BASE.project_roots, partition=partition)
_cohort, COHORT_SOURCE_INVERSE = H.project(BASE._query_cohort,
    [("raw.name=='java/lang/invoke/LambdaForm$MH'", "raw.name=='java/lang/invoke/LambdaForm$DMH'"),
     ("g.get('definition_profile')=='lambdaform-mh-static-entry'", "g.get('definition_profile')==STATIC_LONG_PROFILE ")],
    dict(partition=partition, STATIC_LONG_PROFILE=F.PROFILE))
_queries = clone(BASE._queries, cohort=_cohort)
_query_units = clone(BASE._query_units, _project=_queries)
project_queries = clone(BASE.project_queries, partition=partition, _query_units=_query_units)
hidden_records, FRAME_SOURCE_INVERSE = H.project(FRAMES.hidden_records,
    [("g.get('definition_profile')=='lambdaform-mh-static-entry'", "g.get('definition_profile')==STATIC_LONG_PROFILE "),
     ("raw.name=='java/lang/invoke/LambdaForm$MH'", "raw.name=='java/lang/invoke/LambdaForm$DMH'")],
    dict(STATIC_LONG_PROFILE=F.PROFILE))
_frames = clone(FRAMES.project, hidden_records=hidden_records)
project_frames = clone(BASE.project_frames, partition=partition,
                       FRAMES=types.SimpleNamespace(project=_frames))


def review_sites(shape, carrier, namespace, bspc, sorts, assembly):
    proof, raw = original(namespace)
    require(shape == proof['entry_shape'] and
            len(sorts) == bspc['type_capacity'] == namespace['type_capacity'] and
            bspc['canonical_type_ids']['J'] == 109941 and sorts[109941] == 7,
            'Complete actual sort table and original scalar long result required')
    parameters, result = F.C.P.signature(shape['target_descriptor'])
    ids = bspc['canonical_type_ids']
    names = {F.OBJECT: 'Object', 'I': 'I', 'J': 'J', 'F': 'F', 'D': 'D',
             'Ljava/lang/invoke/MemberName;': 'MemberName'}
    wanted = [ids[names[kind]] for kind in parameters]
    require(result == 'J' and len(carrier['slots']) == len(namespace['slots']),
            'Exact static long result and complete reserved population required')
    rows = []
    for compiled, reserved in zip(carrier['slots'], namespace['slots']):
        cid = reserved['type_id']
        require(compiled['definition']['runtime_type_id'] == cid and sorts[cid] == 1 and
                len(compiled['call_sites']) == 1, 'Exact reserved static-long caller required')
        site = compiled['call_sites'][0]
        packet = K.validate_model(site['key_model'])
        values = dict(signature_kind=2, source_opcode=184, caller_type_id=cid,
            entry_point=K.HANDLER, invocation_descriptor=shape['target_descriptor'],
            raw_parameter_type_ids=wanted, user_parameter_type_ids=wanted[:-1],
            return_type_id=109941, raw_argument_count=len(wanted), user_argument_count=len(wanted)-1,
            original_declaration_uid=46748, constant=proof['static_constant'],
            occurrences=[dict(method_ordinal=0, PC=shape['static_PC'], opcode=184)])
        require(all(site.get(name) == value for name, value in values.items()) and
                site['key_symbol'] == site['key_model']['key_symbol'] and
                assembly.count(SUPPORT.B._byte_lines(site['key_symbol'], packet)) == 1,
                'Complete original long call, full BSGN bytes, result identity and original PC required')
        rows.append(dict(caller=cid, CP=site['constant'], signature_kind=2,
            full_parameter_type_IDs=wanted, full_return_type_ID=109941,
            original_call_PCs=site['occurrences'], complete_BSGN=True,
            raw_key_SHA256=hashlib.sha256(packet).hexdigest(), result_is_GC_reference=False))
    return rows
