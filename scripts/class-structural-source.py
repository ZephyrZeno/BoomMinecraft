"""Select original Class definitions without claiming every method executable.

Loading a Class does not resolve every field/method descriptor or execute its
Code. This finite original-image selection preserves the complete declarations,
current metadata and all missing execution capabilities separately.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 'original_class_structural_selection_supplement_v1'
spec = importlib.util.spec_from_file_location('structural_shared_declarations', ROOT/'scripts/class-declaration-source.py')
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)
need = D.need


def project(args):
    A, inputs, model, namespace, selection = D.project(args, structural=True, schema=SCHEMA)
    inputs.pin('structural_Source_API', __file__)
    inputs.pin('structural_ABI', ROOT/'native-config/class-structural-source-abi.json')
    for record in selection['records']:
        record['selection_scope'] = 'Original definition structure only; no method execution or initialization admission'
        record['executable_methods_admitted'] = False
        record['constructor_reflection_metadata_admitted'] = False
        record['linked_or_verified_state_seeded'] = False
    return A, inputs, model, namespace, selection


def prepare(args):
    A, inputs, model, namespace, selection = project(args)
    out = args.output.resolve()
    need(out.is_relative_to(ROOT/'.boom') and not out.exists(), 'Fresh ignored structural selection output')
    out.mkdir(parents=True)
    selected = A.save(out/'structural-selection.json', selection)
    inputs.unchanged()
    return A.save(out/'verification.json', dict(schema=SCHEMA, verified=True, Source_only=True,
        Source_epoch=model['Source_epoch'], namespace=inputs.refs['namespace'], type_capacity=namespace['type_capacity'],
        base_ClassID=args.base_class, origin_source_id=selection['origin_source_id'],
        original_selection=inputs.refs['original_selection'], original_SourceV=inputs.refs['original_SourceV'],
        outputs=dict(selection=selected), selected_structural_classes=[record['class_id'] for record in selection['records']],
        original_method_declarations=sum(len(record['methods']) for record in selection['records']),
        original_Code_declarations=sum(method['Code_present'] for record in selection['records'] for method in record['methods']),
        exclusions=selection['excluded'], old_SourceV_changed=False, executable_Code_admitted=False,
        native_implementations_admitted=False, constructors_or_initializers_executed=False,
        reflection_of_missing_types_admitted=False, loaded_state_seeded=False, new_Java_IDs=0, root_cells=0,
        coverage=[0, 0, 0], ML_LINK_Native_JVM_Git_executed=False, full_game_ready=False,
        inputs=inputs.refs, inputs_before_after_equal=True))


def validate(path, *, namespace, epoch, closure, sourcev, origin, classes, raw):
    A = D.module('structural_validation_inputs', ROOT/'scripts/class-shared-archive-source.py')
    inputs = A.Inputs()
    proof = inputs.read('structural_supplement', path)
    need(proof['schema'] == SCHEMA and proof['verified'] and proof['Source_only']
         and proof['namespace'] == namespace and proof['Source_epoch'] == epoch
         and proof['original_selection'] == closure and proof['original_SourceV'] == sourcev
         and proof['origin_source_id'] == origin and not proof['old_SourceV_changed']
         and not proof['executable_Code_admitted'] and not proof['native_implementations_admitted']
         and not proof['constructors_or_initializers_executed'] and not proof['loaded_state_seeded']
         and proof['coverage'] == [0, 0, 0], 'Structural loading and executable qualification are distinct')
    selection = inputs.read('structural_records', proof['outputs']['selection'])
    _, actual, _, _, expected = project(argparse.Namespace(
        archive_source=Path(proof['inputs']['archive_Source']['path']), base_class=proof['base_ClassID'],
        original_jar=(Path(proof['inputs']['original_JAR']['path']) if 'original_server_lock' in proof['inputs'] else None),
        server_lock=Path(proof['inputs']['original_server_lock']['path']) if 'original_server_lock' in proof['inputs'] else ROOT / '.boom/locks/server.json'))
    need(actual.refs == proof['inputs'] and selection == expected,
         'Entire structural selection equals reopened original Classes/shards/current metadata')
    result = {}
    import hashlib
    for record in selection['records']:
        cid = record['class_id']
        need(cid not in result and cid in classes and cid in raw, 'Unique actual family Class')
        source = classes[cid]
        need(source['name'] == record['name'] and source['origin']['source_id'] == origin
             and source['origin']['loader'] == 'vanilla-application'
             and source['origin']['sha256'] == record['original_Class_SHA256'] == hashlib.sha256(raw[cid]).hexdigest()
             and source['method_ids'] == record['original_method_ids'], 'Family original identity equals structural declaration')
        result[cid] = record
    need(sorted(result) == proof['selected_structural_classes'], 'Whole structural inventory')
    actual.unchanged()
    return proof, result


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--archive-source', type=Path, default=ROOT/'.boom/class-archive-family-v721-a/source-b/archive-source/verification.json')
    p.add_argument('--base-class', type=int, default=51029)
    p.add_argument('--original-jar', type=Path, help='Original JAR path, exactly bound to its source_id/role/hash by the server lock')
    p.add_argument('--server-lock', type=Path, default=ROOT/'.boom/locks/server.json')
    p.add_argument('--output', type=Path, required=True)
    print(json.dumps(prepare(p.parse_args())), flush=True)
