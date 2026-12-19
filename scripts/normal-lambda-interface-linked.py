"""Check appended Lambda interface receivers in the current linked image.

The interface directory can outlive several Lambda batches. Its original row
counts are the starting point. Replay each batch in order and read every added
receiver from the current image, including those added by previous builds.
"""
import re
import struct


def require(value, reason):
    if not value:
        raise ValueError(reason)


def _index(value):
    return type(value) is int and 0 <= value < 2**32


def _default(record, row, declaration, case, selected):
    """Check a non-overridden default selected from the original declaring interface."""
    cid, uid = record['type_id'], row['method_uid']
    contract = record['contract']
    target = case['selected_target']
    choice = case['selection']
    signature = declaration['name'], declaration['descriptor']
    require((case['host'], case['CP']) == (contract['host']['class_id'], contract['constant'])
            and (case['type_id'], case['resolved_UID']) == (cid, uid)
            and choice['kind'] == 'original-maximally-specific-interface'
            and choice['maximal'] == [uid] and uid in choice['candidates']
            and target['UID'] == uid and target['holder'] == row['holder']
            and target['access'] == row['access'] and row['access'] & 0x50f == 1
            and (target['name'], target['descriptor']) == signature
            and signature != (contract['sam_name'], contract['sam_descriptor'])
            and not any((m['name'], m['descriptor']) == signature for m in record['methods']),
            'Expected an unambiguous, unshadowed original interface default')
    digest = target['Code_SHA256']
    source = target['original_Class_origin']['sha256']
    require(case['original_Code_selected'] is True and case['normal_entry_not_body'] is True
            and case['owner_initialization_requested'] is False and case['entry'] == f'boom_m{uid}'
            and re.fullmatch('[0-9a-f]{64}', digest or '') and re.fullmatch('[0-9a-f]{64}', source or '')
            and target['original_Class']['digest']['sha256'] == source
            and selected.get(str(uid)) == dict(class_id=row['holder'], name=signature[0],
                descriptor=signature[1], code_sha256=digest, source_sha256=source),
            'Original interface default requires a selected Java entry and matching Code')
    return uid


def _target(record, row, declaration, default, selected):
    cid = record['type_id']
    contract = record['contract']
    holder = row['holder']
    signature = contract['sam_name'], contract['sam_descriptor']
    require(_index(cid) and record['class_id'] == record['type']['id'] == cid
            and holder in record['type']['ancestors']
            and contract['interface']['class_id'] in record['type']['ancestors'],
            'Receiver does not implement the original interface')
    require((declaration['owner'], declaration['slot'], declaration['access'])
            == (holder, row['declared_slot'], row['access'])
            and _index(row['method_uid']), 'Different original interface declaration')
    if default is not None:
        return _default(record, row, declaration, default, selected)
    require((declaration['name'], declaration['descriptor']) == signature
            and row['access'] & 0x409 == 0x401, 'Different abstract interface declaration')
    matching = [m for m in record['methods'] if (m['name'], m['descriptor']) == signature]
    require(len(matching) == 1 and matching[0]['class_id'] == cid
            and matching[0]['access'] & 0x409 == 1 and _index(matching[0]['id']),
            'Expected one public instance implementation')
    return matching[0]['id']


def verify(image, symbols, baseline, directory, batches, declarations, *, defaults=(), selected_methods=None):
    """Use ordered (records, interface table edits) pairs and original declarations.

    Callers supply the validated generated class records and the interface
    subset of each dispatch projection. Other dispatch tables are independent.
    All addresses are resolved again after linking.
    """
    inherited = {}
    for case in defaults:
        key = case['type_id'], case['resolved_UID']
        require(all(_index(i) for i in key) and key not in inherited and selected_methods is not None,
                'Distinct interface default evidence and original selection required')
        inherited[key] = case
    rows = {row['table_id']: row for row in directory}
    require(len(rows) == len(directory) and set(baseline) == {f'boom_batch_vtable{i}' for i in rows},
            'Incomplete or repeated interface directory')
    additions = {}
    previous = -1
    used = set()
    for records, edits in batches:
        classes = {}
        for record in records:
            cid = record['type_id']
            require(_index(cid) and cid > previous, 'Generated classes must be in allocation order')
            classes[cid] = record
            previous = cid
        seen = set()
        covered = set()
        for edit in edits:
            tid = edit['id']
            require(_index(tid) and tid in rows and tid not in seen, 'Unexpected interface table edit')
            seen.add(tid)
            row = rows[tid]
            uid = row['method_uid']
            require(edit['resolved_method'] == uid and uid in declarations,
                    'Missing or different original interface method')
            used.add(uid)
            label = f'boom_batch_vtable{tid}'
            base = baseline[label]['rows']
            suffix = additions.setdefault(label, [])
            ids = edit['appended_receiver_types']
            require(_index(base) and _index(edit['old_rows']) and _index(edit['new_rows'])
                    and edit['old_rows'] == base + len(suffix)
                    and edit['new_rows'] == edit['old_rows'] + len(ids) and ids,
                    'Missing or overlapping interface receiver rows')
            require(all(_index(cid) and cid in classes for cid in ids) and ids == sorted(set(ids)),
                    'Receivers must come from the current batch in order')
            for cid in ids:
                default = inherited.pop((cid, uid), None)
                target = _target(classes[cid], row, declarations[uid], default, selected_methods)
                suffix.append((cid, target))
                if default is None:
                    covered.add(cid)
        require(classes and covered == classes.keys(), 'Missing generated interface receivers')
    require(additions and not inherited and used == declarations.keys(), 'Incomplete interface projection')

    verified = {}
    for label, suffix in additions.items():
        start = baseline[label]['rows']
        table = symbols[label]
        magic, version, count, reserved, pointer = struct.unpack('<4IQ', image.at(table, 24))
        require((magic, version, count, reserved) == (0x56445350, 1, start + len(suffix), 0)
                and pointer > image.base and pointer % 8 == 0, 'Invalid linked interface table')
        address = pointer - image.base + start * 16
        for i, (cid, target) in enumerate(suffix):
            actual = struct.unpack('<IIQ', image.at(address + 16 * i, 16))
            entry = symbols[f'boom_m{target}']
            require(actual == (cid, 0, image.base + entry)
                    and image.virtual_section(entry, 1)['flags'] & 0x20000000,
                    'Linked receiver, status or dispatch target changed')
        verified[label] = dict(table=table, rows=count, original_rows=start,
                               receivers=[dict(receiver=c, method=m) for c, m in suffix])
    return verified
