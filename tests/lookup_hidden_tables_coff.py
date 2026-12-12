"""Audit generated Lookup data in normalized Windows x64 COFF objects.

The caller supplies a checked read_coff view of the data object and the
independently replayed class ledger. No launch or PE conclusion is implied.
"""
import hashlib
import struct


def need(value, message):
    if not value:
        raise ValueError(message)


class ReadOnly:
    def __init__(self, obj):
        self.symbols = {}
        for (name, value, section, _, _), _aux in obj['symbols']:
            if section in ('.rdata', '.bss'):
                need(name not in self.symbols, 'Duplicate data symbol '+name)
                self.symbols[name] = (section, value)
        section = obj['sections']['.rdata']
        self.data = section['raw']
        self.relocs = {addr: (kind, int.from_bytes(bytes.fromhex(raw), 'little'), symbol)
                       for addr, kind, raw, symbol in section['relocations']}
        need(len(self.relocs) == section['reloc_count'] and len(self.data) == section['size']
             and not section['flags'] & 0xa0000000, 'Complete non-executable read-only table required')
        self.checked = set()

    def offset(self, name):
        section, value = self.symbols[name]
        need(section == '.rdata' and 0 <= value < len(self.data), 'Expected local read-only symbol '+name)
        return value

    def equal(self, at, raw):
        need(0 <= at and self.data[at:at+len(raw)] == raw, f'COFF data mismatch at {at}')

    def record(self, at, layout, *values):
        self.equal(at, struct.pack('<'+layout, *values))

    def pointer(self, at, name, addend=0, *, local=False):
        need(at in self.relocs and at not in self.checked, f'Missing or duplicate relocation at {at}')
        kind, encoded, symbol = self.relocs[at]
        need((kind, encoded, symbol[0]) == (1, addend, name), f'Expected ADDR64 for {name} at {at}')
        self.record(at, 'Q', addend)
        if local:
            need((symbol[2], symbol[1]) == self.symbols[name], 'Wrong symbol definition for '+name)
        else:
            need((symbol[2], symbol[1]) == (0, 0), 'Expected undefined external '+name)
        self.checked.add(at)

    def finish(self):
        need(self.checked == set(self.relocs), 'Unaccounted read-only relocation')


def check_pool(obj, table, sorts):
    data = ReadOnly(obj)
    base = data.offset('boom_mhn_basic_signature_pool')
    size = len(sorts)
    need(table['type_capacity'] == size and table['type_sort_table']['digest']['sha256'] ==
         hashlib.sha256(sorts).hexdigest(), 'Exact sort table digest required')
    data.record(base, '4I2Q', 0x43505342, 1, 128, size, table['source_epoch'], table['namespace_token'])
    symbol = 'boom_mhn_basic_signature_type_sorts'
    data.pointer(base+32, symbol, local=True)
    ids = table['canonical_type_ids']
    data.record(base+40, '14I', size, 255, *(ids[k] for k in ('Object', 'MemberName', 'NativeEntryPoint', *'ZBCSIJFDV')))
    data.record(base+96, '4Q', 0, 0, 0, 0)
    need(data.offset(symbol) == base+128 and len(data.data) == base+128+size, 'Exact sort table span required')
    data.equal(base+128, sorts)
    data.finish()
    return dict(sorts=size, relocations=len(data.checked))


def check_bank(obj, namespace, bank, *, read_class):
    data = ReadOnly(obj)
    base = data.offset('boom_hidden_class_pool')
    slots, templates, model = bank['slots'], bank['templates'], bank['model']
    count, total = len(slots), len(templates)
    need(namespace['templates'] == templates and len(namespace['all_slots']) == count,
         'Bank and qualified namespace differ')
    epoch = (model['source_epoch'], model['namespace_token'])
    data.record(base, '4I', 0x50434448, 6, 256, count)
    data.record(base+112, '2Q', *epoch)
    data.record(base+200, '2I', total, 32)
    data.record(base+216, '2I', total, 64)
    data.record(base+240, '2IQ', namespace['type_capacity'], count, 0)
    for offset, name in ((16, 'boom_heap_ptr'), (24, 'boom_runtime_type_map'), (32, 'boom_java_class_pool'),
                         (40, 'boom_t4925'), (80, 'boom_mhn_method_pool'), (88, 'boom_layout4925'),
                         (96, 'boom_layout4484'), (104, 'boom_layout4680'), (224, 'boom_class_protection_domain_pool')):
        data.pointer(base+offset, name)
    for offset, name in ((48, 'hcd_template_bytes'), (64, 'boom_hidden_class_slots'), (72, 'boom_hidden_class_bank'),
                         (176, 'hcd_expected_name'), (192, 'hcd_template_directory'),
                         (208, 'hcd_template_policies'), (232, 'boom_hidden_class_slot_type_ids')):
        data.pointer(base+offset, name, local=True)
    need(data.symbols['boom_hidden_class_bank'] == ('.bss', 0)
         and data.symbols['boom_hidden_class_records'] == ('.bss', 128)
         and obj['sections']['.bss']['size'] == 128+128*count, 'Mutable records must have independent storage')
    directory = data.offset('hcd_template_directory')
    policies = data.offset('hcd_template_policies')
    table = data.offset('boom_hidden_class_slots')
    ids = data.offset('boom_hidden_class_slot_type_ids')
    need(directory+total*32 == policies and policies+total*64 == base and table == base+256
         and ids+4*count == len(data.data), 'Exact HCD6 directory, policy and sparse mapping spans required')
    def blob_label(i):
        return 'hcd_template_bytes'+(f'_{i}' if i else '')

    cursor = 0
    for i, template in enumerate(templates):
        blob = read_class(template['class_file'])
        need(hashlib.sha256(blob).hexdigest() == model['template_sha256s'][i] == template['class_file']['digest']['sha256'],
             'Incorrect original Classfile digest')
        data.equal(data.offset(blob_label(i)), blob)
        positions = [j for j, row in enumerate(slots) if row['template_index'] == i]
        need(positions and positions == list(range(cursor, cursor+len(positions))), 'Incomplete template slot span')
        pos = directory+32*i
        data.pointer(pos, blob_label(i), local=True)
        data.record(pos+8, 'QII', len(blob), i, len(positions))
        cursor += len(positions)
        name = f'hcd_template_name_{i}'
        data.pointer(pos+24, name, local=True)
        at = data.offset(name)
        need(at in data.relocs, 'Missing name character array')
        units = data.relocs[at][2][0]
        data.pointer(at, units, local=True)
        chars = model['template_defined_names'][i].encode('utf-16-le')
        data.record(at+8, '2I', len(chars)//2, 0)
        data.equal(data.offset(units), chars)
        policy, pos = model['template_policies'][i], policies+64*i
        data.record(pos, '8I', *(policy[k] for k in ('profile', 'lookup_type_id', 'loader_index', 'module_index',
                    'flags', 'initialize_mask', 'class_data_mode', 'class_data_type_id')))
        if policy['profile'] == 1:
            data.pointer(pos+32, 'boom_layout4925')
        else:
            data.record(pos+32, 'Q', 0)
        data.record(pos+40, '4IQ', policy['class_flags'], policy['nullable_initializer'],
                    policy['static_root_cells'], policy['method_count'], 0)
    need(cursor == count, 'Unowned definition slot')
    for i, (row, original) in enumerate(zip(slots, namespace['all_slots'])):
        cid, template = original['type_id'], original['template_index']
        first, n = original['methods'][0]['id'], len(original['methods'])
        need((row['type_id'], row['template_index'], row['first_method_uid'], row['method_count']) ==
             (cid, template, first, n), 'Physical and qualified slot differ')
        pos = table+64*i
        data.record(ids+4*i, 'I', cid)
        data.record(pos, 'II', cid, template)
        data.pointer(pos+8, 'boom_class'+str(cid))
        data.pointer(pos+16, 'boom_t'+str(cid))
        data.pointer(pos+24, 'boom_java_class_roots', 8*cid)
        cells = int('static_field' in original)
        if cells:
            data.pointer(pos+32, f'boom_s{cid}_0')
        else:
            data.record(pos+32, 'Q', 0)
        data.record(pos+40, 'QII', cells, first, n)
        symbol = f'hcd_definition_binding_{i}'
        data.pointer(pos+56, symbol, local=True)
        pos = data.offset(symbol)
        data.record(pos, '4I2Q', cid, first, n, i, *epoch)
        data.pointer(pos+32, blob_label(template), local=True)
        data.pointer(pos+40, 'boom_class'+str(cid))
        data.pointer(pos+48, 'boom_t'+str(cid))
        data.record(pos+56, 'Q', 0)
    data.finish()
    return dict(templates=total, slots=count, relocations=len(data.checked))


def check_signatures(obj, table, packets):
    """Locate each independently canonicalized key by its real COFF symbol."""
    data = ReadOnly(obj)
    need(packets, 'Complete expected signature set required')
    spans = []
    for name, raw in packets.items():
        pos = data.offset(name)
        need(len(raw) >= 64 and raw[:4] == b'BSGN', 'Complete basic signature required')
        abi, header, used = struct.unpack_from('<3I', raw, 4)
        need(abi in (1, 2) and header == 64 and used == len(raw), 'Invalid signature record header')
        need(struct.unpack_from('<2QI', raw, 32) ==
             (table['source_epoch'], table['namespace_token'], table['type_capacity']),
             'Signature table domain or capacity mismatch')
        data.equal(pos, raw)
        spans.append((pos, pos+len(raw)))
    spans.sort()
    need(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), 'Overlapping signature symbols')
    need(not any(start < pos+8 and pos < end for start, end in spans for pos in data.relocs),
         'Signature data may not be subject to relocation')
    return len(spans)
