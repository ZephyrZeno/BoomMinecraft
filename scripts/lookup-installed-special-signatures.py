"""Carry the most recently linked linkToSpecial packets into the next capacity change."""
import importlib.util
from pathlib import Path


_spec = importlib.util.spec_from_file_location(
    'installed_inline_signatures', Path(__file__).with_name('derived-inline-signature-source.py'))
INLINE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(INLINE)
require = INLINE.require


def installed_unit(plan, slots, table, models, owner, assembly):
    """Match the previous link plan to the exact class, method, packet and assembly owner."""
    index = plan['template_index']
    role = 'derived-Class-TYPE-static-init-literal-template' + str(index)
    require(plan['verified'] and plan['profile'] == 'lambdaform-dmh-special'
            and owner['role'] == role
            and [row['object'] for row in plan['additions'] if row['role'] == role] == [owner['object']],
            'Expected the installed special template data object')
    keys = {row['symbol']: row for row in plan['special_keys']}
    by_type = {slot['type_id']: slot for slot in slots}
    require(len(keys) == len(plan['special_keys']) == plan['slots'] == len(models)
            == len(slots) == len(by_type) > 0, 'One signature per installed slot required')
    stored = {label: raw for label, (raw, _) in INLINE.R._blocks(assembly).items() if raw[:4] == b'BSGN'}
    require(stored.keys() == keys.keys(), 'Installed packet inventory changed')
    for model in models:
        raw = INLINE.D.validate_model(model)
        symbol = model['signature_symbol']
        key = keys.pop(symbol, None)
        slot = by_type.pop(model['caller']['id'], None)
        require(key and slot and slot['template_index'] == index
                and all(model[k] == table[k] for k in ('type_capacity', 'source_epoch', 'namespace_token')),
                'Signature belongs to a different slot or type namespace')
        entry = slot['methods'][0]
        use = dict(UID=entry['id'], PCs=[key['pc']], class_id=slot['type_id'], name=entry['name'],
                   descriptor=entry['descriptor'], source_sha256=slot['source_sha256'],
                   code_sha256=entry['code_sha256'])
        require(model['original_selected_uses'] == [use] and key['caller'] == entry['id']
                and key['label'] == model['label'] and key['handler'] == model['handler']
                and key['packet'] == raw.hex() and stored[symbol] == raw,
                'Original caller, linked key and assembled packet must agree')
    return dict(role=role, assembly=owner['assembly'], key_count=len(models))


def extend(prior, unit, models_ref):
    """Retain the existing inventory or reject a duplicate owner before any reassembly."""
    count = unit['key_count']
    require(prior['verified'] and count > 0 and not any(u['role'] == unit['role'] for u in prior['units']),
            'Expected a new, independently checked signature unit')
    units = [*prior['units'], dict(role=unit['role'], assembly=unit['assembly'], consumer_key_models=models_ref)]
    return dict(units=units, unique_ABI1_keys=prior['unique_ABI1_keys'] + count,
                unique_ABI2_consumers=prior['unique_ABI2_consumers'])
