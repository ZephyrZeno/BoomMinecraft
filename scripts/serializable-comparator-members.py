"""Bind the serializable comparator to the reflection and MethodHandle tables.

The constructor keeps slot 0 in the separate constructor provider. writeReplace
is private but must still exist in the declared-method directory. This projector
does not install the resulting tables into an executable.
"""
import importlib.util
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location('comparator_members_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


T = load('serializable-comparator-runtime')
B = load('normal-lambda-batch-members-source')
S, require = T.S, T.require


# Keep the existing member reader, declared attributes, UID checks and field
# validation. Only this generated class has two direct interfaces and four slots.
_model, MEMBER_INVERSE = T.J.H.project(B.model, [
    ("record['contract']['rule'] == V.C.RULE", "record['contract']['rule'] == S.RULE"),
    ("V.semantics(blob, record['contract'], record)", "S.verify(blob, record['contract'])"),
    ('len(frames) == 3', 'len(frames) == len(S.METHODS)'),
    ('len(holders) + index, 1]', 'len(holders) + len(interfaces), len(raw.interfaces)]'),
    ('declared_method_count=3', 'declared_method_count=len(raw.methods)'),
    ("interfaces.append(plan['interface']['class_id'])",
     "interfaces.extend([plan['interface']['class_id'], plan['marker_interface']['class_id']])"),
], dict(S=S))


def check_bindings(record, model, type_ids):
    """Cross-check both interface indices and the private method's exact slot."""
    cid = record['type_id']
    plan = record['contract']
    T.verify_methods(record, model['baseline']['method_capacity'])
    owner, = model['ClassRows64']
    row = owner['ClassRows64']
    ids = [plan['interface']['class_id'], plan['marker_interface']['class_id']]
    require(owner['type_id'] == cid and owner['declared_method_count'] == 4
            and owner['first_method_uid'] == record['methods'][0]['id']
            and row[0] == record['object_constructor']['class_id'] == type_ids[S.K.OBJECT]
            and row[6:8] == [model['original_interface_holder_count'], 2]
            and model['captured_interface_holders'] == model['normal_interface_holders'] == ids
            and len(set(ids)) == 2, 'Wrong comparator class or direct-interface range')
    nest, = model['nest_facts']
    require(nest['lookup_host'] == ids[0] and nest['type_id'] == cid
            and nest['effective_nest'] == row[4] == nest['original_host_ClassRows64'][4],
            'Comparator must inherit the original lookup nest')
    capture, = plan['captures']
    field, = model['capture_field_facts']
    require(field['class_id'] == cid and field['type_id'] == type_ids[capture]
            and field['field_id'] == record['layout']['fields'][0]['id']
            and field['reference'] and field['access'] == 0x1012, 'Wrong captured key extractor')
    expected = [([type_ids[capture]], ids[0]),
                ([type_ids[S.K.OBJECT]] * 2, type_ids['I']), ([], type_ids[S.K.OBJECT])]
    require(len(model['NMTH_rows']) == len(model['MHCT_rows']) == len(expected)
            and model['constructors_excluded_from_NMTH_and_MHCT'], 'Incorrect constructor routing')
    for slot, (normal, target, signature) in enumerate(zip(model['NMTH_rows'], model['MHCT_rows'], expected), 1):
        method = record['methods'][slot]
        require((normal['parameters'], normal['return_type']) == signature
                and normal['name'] == method['name'] and normal['slot'] == slot
                and normal['owner'] == target['holder'] == cid
                and normal['modifiers'] == target['modifiers'] == method['access']
                and target['UID'] == method['id'] and target['entry'] == f"boom_m{method['id']}"
                and target['state'] == 1 and target['pending'] is None,
                'Wrong comparator reflection signature, access or raw target')


def members(sources, prior, namespace, assemblies, type_ids, nestmate_proof, *, selection, stop):
    record, = namespace['new_normal_additions']
    blob = T.B.checked(record['class_file']).read_bytes()
    validate = T.validator(sources, prior, selection, stop)
    validate(record, blob, prior['type_capacity'], prior['method_capacity'], prior['field_capacity'])
    factory = sources.lookup('bootstrap', 'java/lang/invoke/InnerClassLambdaMetafactory')
    require(factory['origin']['source_id'] == 'jdk:java.base'
            and factory['origin']['sha256'] == nestmate_proof['original_factory_Class_SHA256']
            and factory['origin'] == nestmate_proof['original_factory_Class'], 'Original factory proof required')
    descriptors = {S.K.OBJECT, record['contract']['captures'][0], 'L' + S.K.OWNER + ';'}
    require(set(type_ids) == descriptors | {'V', 'I'}
            and all(type(v) is int and v >= 0 for v in type_ids.values())
            and len(set(type_ids.values())) == len(type_ids)
            and all(sources.ty('bootstrap', d)['id'] == type_ids[d] for d in descriptors),
            'Incomplete or ambiguous comparator descriptors')
    model = _model([record], namespace, assemblies, type_ids, nestmate_proof, reference_captures=True)
    check_bindings(record, model, type_ids)
    return dict(model, comparator_member_inverse=MEMBER_INVERSE)
