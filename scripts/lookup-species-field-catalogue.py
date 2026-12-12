"""Extend the original field lookup data for a source-qualified bootstrap Species.

The FLUP field rows are compact, but every returned FieldID is the one in
the actual UFMP directory. Gaps between the original class prefix and a named
generated class have neither a searchable declaration nor a type descriptor.
"""
import hashlib
import re
import struct


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def unpack(payload):
    """Only accept the aligned, canonical FLUP80 representation."""
    require(len(payload) >= 80, 'Missing field lookup header')
    header = struct.unpack_from('<16I2Q', payload)
    require(header[:3] == (0x50554C46, 1, len(payload)) and header[13:] == (32, 40, 0, 0, 0)
            and 0 < header[3] <= 0x100000 and header[4] <= 0x1000000 and len(payload) < 0x40000000,
            'Field lookup dimensions or version differ')
    result = []
    end = 80
    for count, offset, stride in zip(header[3:8], header[8:13], (32, 40, 4, 4, 2)):
        require(offset == (end+7) & ~7 and not any(payload[end:offset])
                and offset + stride*count <= len(payload), 'Truncated or overlapping field index region')
        end = offset + stride*count
        result.append(payload[offset:end])
    require(end == len(payload), 'Unexpected field index suffix')
    return result


def pack(chunks):
    output, offsets, counts = bytearray(80), [], []
    require(len(chunks) == 5, 'Expected five field index regions')
    for data, size in zip(chunks, (32, 40, 4, 4, 2)):
        require(len(data) % size == 0, 'Incomplete field index row')
        counts.append(len(data)//size)
        output.extend(bytes((-len(output)) % 8))
        offsets.append(len(output))
        output.extend(data)
    struct.pack_into('<16I', output, 0, 0x50554C46, 1, len(output), *counts, *offsets, 32, 40, 0)
    return bytes(output)


def extend(payload, cid, parent, fields):
    """Retain all old relative string offsets and the parent's original DFS search."""
    parts = unpack(payload)
    classes, original, interfaces, order, strings = parts
    old_count, first = len(classes)//32, len(original)//40
    require(0 <= parent < old_count <= cid < 0x100000 and 0 < len(fields) <= 65535,
            'New named class and original superclass required')
    parent_row = struct.unpack_from('<8I', classes, 32*parent)
    start, count, status = parent_row[5:]
    require(status == 1 and count and 4*(start+count) <= len(order), 'Unresolved parent lookup order')
    inherited = order[4*start:4*(start+count)]
    ids = struct.unpack(f'<{count}I', inherited)
    require(ids[0] == parent and len(set(ids)) == count and
            all(i < old_count and struct.unpack_from('<I', classes, 32*i+28)[0] == 1 for i in ids),
            'Every inherited holder must be an available original class')
    require(first <= fields[0]['id'] and fields[-1]['id'] < 0x1000000, 'Original or overflowing FieldID')
    names = set()
    extra, text = bytearray(), bytearray()

    def append(value):
        raw = value.encode('utf-16-le', 'surrogatepass')
        require(0 < len(raw)//2 <= 65535, 'Invalid name or descriptor length')
        pos = (len(strings)+len(text))//2
        text.extend(raw)
        return pos, len(raw)//2

    for index, field in enumerate(fields):
        key = (field['name'], field['descriptor'])
        require(key not in names and field['class_id'] == cid and field['index'] == index
                and field['id'] == fields[0]['id']+index, 'Duplicate, reordered or foreign declaration')
        names.add(key)
        extra.extend(struct.pack('<10I', *append(key[0]), *append(key[1]), field['id'], index,
                                 field['access'], field['type_id'], field['storage_bytes'], field['kind']))
    row = struct.pack('<8I', first, len(fields), len(interfaces)//4, 0, parent, len(order)//4, count+1, 1)
    result = pack([classes+bytes((cid-old_count)*32)+row, original+extra, interfaces,
                   order+struct.pack('<I', cid)+inherited, strings+text])
    new = unpack(result)
    require(pack([block[:len(old)] for block, old in zip(new, parts)]) == payload,
            'Original field lookup prefix was not preserved')
    return result


def qualify(record, definition, raw, digest, type_ids):
    """Check the actual Classfile, generated reservation and loader policy together."""
    cid = record['type_id']
    parent = record['type']['parent_component']
    name = 'java/lang/invoke/BoundMethodHandle$Species_LI'
    require(record['definition_profile'] == 'ordinary-generated-named-Class-v1'
            and record['class_id'] == definition['class_id'] == record['type']['id'] == cid
            and record['raw_class_name'] == record['type']['name'] == raw.name == definition['name'] == name
            and record['source_sha256'] == record['type']['source_sha256'] == definition['original_Class_SHA256'] == digest
            and raw.parent == 'java/lang/invoke/BoundMethodHandle' and not raw.interfaces
            and definition['parent'] == definition['lookup_type_id'] == parent and definition['dependencies'] == [parent]
            and definition['policy'] == 8 and definition['lookup_strong_link_required'] and definition['ordinary_generated']
            and definition['defining_loader'] == definition['module'] == 0 and not definition['executable_admission_pending']
            and record['type']['defining_loader'] == 'bootstrap' and record['definition_flags'] == 4
            and not record['hidden'] and not record['class_data_present'], 'Unqualified bootstrap named class')
    expected = [('BMH_SPECIES', 'Ljava/lang/invoke/BoundMethodHandle$SpeciesData;', 8, 9, 8),
                ('argL0', 'Ljava/lang/Object;', 16, 9, 8), ('argI1', 'I', 16, 5, 4)]
    fields = record['fields']
    require(len(fields) == len(raw.fields) == len(expected) and record['layout']['abi'] == 2
            and record['layout']['fields'][-2:] == fields[1:] and [f['offset'] for f in fields[1:]] == [32, 40]
            and record['layout']['payload_bytes'] == 46 and record['layout']['reference_prefix'] == 5,
            'Exact compact field layout required')
    result = []
    for index, (row, original, spec) in enumerate(zip(fields, raw.fields, expected)):
        require((row['name'], row['descriptor'], row['access'], row['kind'], row['storage_bytes']) == spec
                and all(row[k] == original[k] for k in ('name', 'descriptor', 'access'))
                and original['constant_value'] is None and row['class_id'] == cid and row['index'] == index
                and row['id'] == fields[0]['id']+index and row['width'] == row['storage_bytes']
                and row['reference'] is (row['kind'] == 9), 'Original declaration differs from the reservation')
        result.append(dict(row, type_id=type_ids[row['descriptor']]))
    require(len({f['type_id'] for f in result}) == 3, 'Field type identities must remain distinct')
    return result


def resolver(source, cid, name, original_classes, original_types):
    """Keep the shared header stable. Only the field service uses the expanded view."""
    require(0 < original_classes <= original_types <= cid < 0x100000 and
            re.fullmatch(r'java/lang/invoke/BoundMethodHandle\$Species_LI', name), 'Unexpected descriptor domain')
    descriptor = 'L'+name+';'
    rows = source.split('mhf_descriptors LABEL BYTE\n', 1)[1].split('mhf_descriptor0 LABEL WORD\n', 1)[0]
    require(rows.count(' QWORD OFFSET mhf_descriptor') == original_types and
            rows.count(' DWORD ') == original_types, 'Existing type descriptor directory length differs')
    records = source.split('mhf_record_classes LABEL BYTE\n', 1)[1].split('ALIGN 8\n', 1)[0]
    require(sum(len(line[6:].split(',')) for line in records.splitlines() if line.startswith(' BYTE ')) ==
            original_classes, 'Existing record directory length differs')
    record_end = 'ALIGN 8\nmhf_descriptors LABEL BYTE\n'
    string_start = 'mhf_descriptor0 LABEL WORD\n'
    tag = 'mhf_named_descriptor_'+str(cid)
    padding = f' QWORD {(cid-original_types)*2} DUP(0)\n' if cid > original_types else ''
    append = padding+f' QWORD OFFSET {tag}\n DWORD {len(descriptor)},257\n'
    append += tag+' LABEL WORD\n WORD '+','.join(str(ord(ch)) for ch in descriptor)+'\n'
    # Other method-handle providers compare the public descriptor count with
    # their own source prefix. Keep those contracts and the reflective path.
    start = source.index('boom_mhn_field_pool DWORD ')
    end = source.index('ALIGN 8\nmhf_exceptions LABEL QWORD', start)
    header = source[start:end]
    old_types = f'boom_mhn_field_pool DWORD 05246484Dh,1,256,{original_types}\n'
    old_classes = f' DWORD {original_classes},0\n QWORD 0,0,0\n'
    require(header.count(old_types) == header.count(old_classes) == 1 and
            source.count('boom_mhn_named_field_pool') == 0, 'Invalid original field service header')
    expanded = header.replace(old_types, f'boom_mhn_named_field_pool DWORD 05246484Dh,1,256,{cid+1}\n')
    expanded = expanded.replace(old_classes, f' DWORD {cid+1},0\n QWORD 0,0,0\n')
    before_load = ' mov rbx,rcx\n lea r13,boom_mhn_field_pool\n mov QWORD PTR [rsp+40],0\n'
    after_load = before_load.replace('boom_mhn_field_pool', 'boom_mhn_named_field_pool')
    require(source.split('mhf_service PROC FRAME\n', 1)[1].split('mhf_service ENDP', 1)[0].count(before_load) == 1,
            'The field service must bind the original pool exactly once')
    changes = [
        (header, header+'ALIGN 8\nPUBLIC boom_mhn_named_field_pool\n'+expanded),
        (before_load, after_load),
        (record_end, f' BYTE {cid+1-original_classes} DUP(0)\n'+record_end),
        (string_start, append+string_start)]
    result = source
    for before, after in changes:
        require(result.count(before) == 1, 'Ambiguous or missing data block')
        result = result.replace(before, after, 1)
    restored = result
    for before, after in reversed(changes):
        require(restored.count(after) == 1, 'Data changes are not uniquely reversible')
        restored = restored.replace(after, before, 1)
    code = result.split('; MHFR256/1.', 1)[1].replace(after_load, before_load, 1)
    require(restored == source and code == source.split('; MHFR256/1.', 1)[1] and result.count(header) == 1,
            'Field service procedure or existing tables changed')
    return result, dict(original_SHA256=hashlib.sha256(source.encode()).hexdigest(), edits=changes)
