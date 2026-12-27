"""Verify a bound receiver and all original uses of a shared method reference in a PE."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from struct import pack


def _load(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


LAYOUT = _load('normal-lambda-bound-supplier-linked')
CALLBACK = _load('original-callback-linked')
require = CALLBACK.require


def _accessor(image, symbols, fid, field):
    """Check both RIP-relative address loads and the tail jump to the field resolver."""
    at = symbols[f'boom_field_map{fid}']
    code = (b'\x4c\x8d\x05' + pack('<i', field - at - 7)
            + b'\x4c\x8d\x0d' + pack('<i', symbols['boom_runtime_type_map'] - at - 14)
            + b'\xe9' + pack('<i', symbols['boom_field_address'] - at - 19))
    require(at > 0 and image.virtual_section(at, len(code))['flags'] & 0xa0000000 == 0x20000000
            and image.at(at, len(code)) == code, 'Different receiver field accessor')
    return at


def verify(image, symbols, request, record, plan, calls, materialized):
    """Bind the classfile, factory and dispatch table to verified bytecode call spans."""
    contract, cid = record['contract'], record['type_id']
    label = contract['binding_label']
    layout = record['layout']
    require(request['factory_only'] and not request['compiler_requests']
            and request['factory_contracts'] == [contract] and request['factory_labels'] == [label]
            and plan['receivers'] == [cid] and record['class_id'] == cid
            and contract['invocation']['receiver_source'] == 'capture0'
            and layout['reference_prefix'] == 1 and layout['payload_bytes'] == 8
            and len(layout['fields']) == 1, 'Expected one captured receiver')
    field, = layout['fields']
    require(field['reference'] and field['offset'] == 0 and field['storage_bytes'] == 8
            and contract['captures'] == [field['descriptor']], 'Different captured receiver field')
    ctor, factory, sam = record['methods']
    original = contract['source_instruction']
    occurrences = contract.get('source_instructions', [original])
    sites = {(r['method'], r['pc']) for r in occurrences}
    require(sites and original == occurrences[0] and len(sites) == len(occurrences) == len(plan['sites']) == len(calls)
            and {(s['caller'], s['PC']) for s in plan['sites']} == sites
            and {(s['caller'], s['PC']) for s in calls} == sites
            and all(s['factory'] == factory['id'] and s['label'] == label and s['end_PC'] == s['PC'] + 5
                    for s in plan['sites']), 'Different shared method reference sites')
    uid = contract['implementation_member']['method']
    thunk = f'boom_generated_virtual_dispatch_{uid}'
    require(request['retained_implementation_ids'] == [uid]
            and list(plan['package_dispatch']) == [thunk]
            and request['factory_dispatch_tables'] == [plan['package_dispatch'][thunk]]
            and plan['package_dispatch'][thunk]['resolved_method'] == uid
            and plan['targets'] == [[ctor['id'], 'boom_m' + str(record['object_constructor']['method'])],
                                    [factory['id'], 'boom_m' + str(ctor['id'])], [sam['id'], thunk]],
            'Different retained receiver dispatch')
    capture = LAYOUT.verify_layout(image, symbols, dict(receiver=cid, field=field['id']))
    accessor = _accessor(image, symbols, field['id'], capture['field'])
    report = CALLBACK.verify(image, symbols, plan, calls, materialized)
    return dict(report=report, capture_layout=capture, field_map_RVA=accessor, execution_inferred=False)
