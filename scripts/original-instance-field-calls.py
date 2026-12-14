"""Derive getfield/putfield call sites from declared instance fields and packed layouts."""
from hashlib import sha256
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location('instance_calls_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


LAYOUT = _load('original-instance-field-layout-source')
IR = _load('verify-translation-ir')
WIDTHS = dict(Z=1, B=1, C=2, S=2, I=4, F=4, J=8, D=8)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def plan(method, raw, layout, maps):
    """Bind each access to an original slot, including repeated uses of a field.

    Only directly declared, non-volatile fields are eligible. A superclass
    reference needs resolution against the original class hierarchy first.
    """
    cid, uid, slot = method['Class'], method['UID'], method['declared_slot']
    require(0 <= slot < len(raw.methods), 'Missing original method')
    decl = raw.methods[slot]
    require(all(decl[k] == method[k] for k in ('name', 'descriptor', 'access'))
            and not decl['access'] & 0x500, 'Wrong or non-Code method')
    code = raw.code(decl)['bytes']
    ops = list(IR.stream(code))
    require(method['Code_hex'] == code.hex() and method['Code_SHA256'] == sha256(code).hexdigest()
            and method['emitted_PCs'] == [op['pc'] for op in ops], 'Different original code or positions')
    data = layout['candidate']
    require(not layout['diagnostic'] and layout['class_id'] == data['class'] == cid
            and layout['name'] == raw.name and layout['source_sha256'] == method['Class_SHA256'],
            'Different caller layout')
    own = [f for f in data['fields'] if f['member']['owner'] == cid]
    LAYOUT.inventory([f['member'] for f in own], raw.fields, cid)
    by_slot = {f['member']['index']: f for f in own}
    prefix = data['reference_prefix'] * 8
    require(0 <= prefix <= data['payload_bytes'], 'Invalid reference prefix')
    sites = []
    for op in ops:
        if op['opcode'] not in (180, 181):
            continue
        pc, end = op['pc'], op['next']
        cp = int.from_bytes(code[pc + 1:end], 'big')
        member = raw.member(cp)
        desc = member['descriptor']
        matches = [i for i, f in enumerate(raw.fields)
                   if (f['name'], f['descriptor']) == (member['name'], desc)]
        require(member['owner'] == raw.name and len(matches) == 1
                and not raw.fields[matches[0]]['access'] & 0x48, 'Expected one declared non-volatile instance field')
        index, = matches
        field = by_slot[index]
        ref = desc.startswith(('L', '['))
        width = 8 if ref else WIDTHS.get(desc)
        offset = field['offset']
        require(width and field['reference'] is ref and field['storage_bytes'] == width
                and type(offset) is int and offset % width == 0 and 0 <= offset <= data['payload_bytes'] - width
                and (offset + width <= prefix if ref else offset >= prefix), 'Invalid packed field storage')
        found = [m for m in maps if m['declaring_class'] == cid and m['declaring_field'] == index]
        require(len(found) == 1, 'Missing or ambiguous field map')
        record, = found
        fid, rows = record['id'], record['rows']
        require(type(fid) is int and fid >= 0 and record['reference'] is ref and record['storage_bytes'] == width
                and sum(m['id'] == fid for m in maps) == 1
                and len({row['receiver_class'] for row in rows}) == len(rows)
                and dict(receiver_class=cid, offset=offset) in rows, 'Field map differs from layout')
        sites.append(dict(caller=uid, PC=pc, end_PC=end, label=f'boom_field_map{fid}',
                          opcode=op['opcode'], constant=cp, field=member, index=index,
                          offset=offset, storage_bytes=width, reference=ref, map_id=fid))
    return sites


def calls(sites):
    """Use the same plan format as original-method-steps-linked and the COFF caller check."""
    return [{key: s[key] for key in ('caller', 'PC', 'end_PC', 'label')} for s in sites]
