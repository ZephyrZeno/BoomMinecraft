"""Check proposed AMD64 callback metadata using the actual COFF bytes and relocations."""
from bisect import bisect_right
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from struct import iter_unpack, pack, unpack_from


spec = spec_from_file_location('directory_coff', Path(__file__).with_name('assembly-root-directory-coff.py'))
ROOTS = module_from_spec(spec)
spec.loader.exec_module(ROOTS)
require = ROOTS._check


class Object:
    """Read ordinary and extended COFF relocation counts, retaining private directory boundaries."""
    def __init__(self, raw):
        self.raw = raw
        require(len(raw) >= 20, 'Truncated metadata COFF')
        machine, count, _, table, nsyms, optional, _ = unpack_from('<HHIIIHH', raw)
        strings = table + 18 * nsyms
        require(machine == 0x8664 and 0 < count <= 4096 and not optional
                and 20 + 40 * count <= table and strings + 4 <= len(raw)
                and strings + unpack_from('<I', raw, strings)[0] == len(raw), 'Invalid metadata COFF')
        self.sections = {}
        for i in range(1, count + 1):
            name, _, _, size, start, rel, _, number, _, flags = unpack_from('<8s6I2HI', raw, 20 + 40 * (i-1))
            if flags & 0x01000000:
                require(20 + 40 * count <= rel <= table - 10, 'Invalid extended relocation offset')
                total, symbol, kind = unpack_from('<IIH', raw, rel)
                require(number == 65535 and total > 65535 and not symbol and not kind, 'Invalid relocation overflow')
                number, rel = total - 1, rel + 10
            require((not start or 20 + 40 * count <= start <= table - size)
                    and (not number or 20 + 40 * count <= rel <= table - 10 * number), 'Invalid section interval')
            self.sections[i] = dict(id=i, name=name.rstrip(b'\0').decode('ascii'), size=size, start=start,
                                    flags=flags, nrel=number, reloc=rel)
        self.public, self.symbols = {}, {}
        i = 0
        while i < nsyms:
            name, pos, sid, kind, storage, aux = unpack_from('<8sIhHBB', raw, table + 18 * i)
            if name[:4] == bytes(4):
                start = strings + unpack_from('<I', name, 4)[0]
                end = raw.find(b'\0', start)
                require(strings + 4 <= start < end, 'Invalid COFF metadata name')
                name = raw[start:end]
            name = name.rstrip(b'\0').decode('ascii')
            require(sid <= count and i + aux < nsyms, 'Invalid COFF metadata symbol')
            row = name, pos, sid, kind, storage
            self.symbols[i] = row
            if storage == 2 and sid > 0:
                require(name not in self.public, 'Duplicate symbol in metadata input')
                self.public[name] = row
            i += 1 + aux

    def bytes(self, section, pos, size):
        require(section['start'] and 0 <= pos <= section['size'] - size and size >= 0, 'Invalid section read')
        start = section['start'] + pos
        return self.raw[start:start + size]

    def relocations(self, section):
        start = section['reloc']
        rows = memoryview(self.raw)[start:start + 10 * section['nrel']]
        for pos, key, kind in iter_unpack('<IIH', rows):
            width = 8 if kind == 1 else 4
            require(1 <= kind <= 9 and key in self.symbols and pos + width <= section['size'],
                    'Invalid directory relocation')
            yield pos, kind, width, self.symbols[key]

    def location(self, name, extent):
        if name != 'boom_runtime_type_map':
            return ROOTS._location(self, name, extent, '.rdata')
        # Runtime initialization populates the slot directory in this writable header.
        label = self.public[name]
        part = self.sections[label[2]]
        require(part['name'] == '.data' and part['flags'] & 0xe0000040 == 0xc0000040
                and label[1] % 8 == 0 and label[1] + extent <= part['size'], 'Invalid mutable type map')
        return part, label[1]

    def data(self, name, offset, length):
        require(offset >= 0 and length >= 0, 'Invalid metadata extent')
        section, start = self.location(name, offset + length)
        return self.bytes(section, start + offset, length)

    def pointers(self, requests):
        """Require exact, zero-addend ADDR64 references to the expected symbols."""
        groups = {}
        for label, delta, target in requests:
            part, pos = self.location(label, delta + 8)
            refs = groups.setdefault(part['id'], {})
            require(pos + delta not in refs and not any(self.bytes(part, pos + delta, 8)),
                    'Repeated or offset directory pointer')
            refs[pos + delta] = self.public.get(target, (target, 0, 0, 0, 2))
        for sid, refs in groups.items():
            seen = set()
            for at, kind, width, row in self.relocations(self.sections[sid]):
                if at in refs:
                    require(at not in seen and (kind, width, row) == (1, 8, refs[at]),
                            'Different metadata pointer target')
                    seen.add(at)
            require(seen == refs.keys(), 'Missing directory reference')


def verify_types(globals_obj, rows_obj, new, record):
    cid, count = record['type_id'], new['runtime_rows']
    require(new['type_capacity'] == cid + 1 and count == new['old_runtime_rows'] + 1,
            'Expected one appended runtime row')
    header = globals_obj.data('boom_runtime_type_map', 0, 16)
    require(unpack_from('<4I', header) == (0x52545950, 2, count, cid + 1), 'Different runtime map')
    globals_obj.pointers([('boom_batch_type_descriptors', cid * 8, f'boom_t{cid}'),
                          ('boom_runtime_type_map', 16, 'boom_batch_runtime_rows')])
    index = (count - 1) * 40
    label = 'boom_batch_runtime_rows'
    row = rows_obj.data(label, index, 40)
    layout = record['layout']
    require(unpack_from('<2IQ2I', row, 16) ==
            (cid, 0, layout['payload_bytes'], layout['reference_prefix'], 0), 'Different callback object layout')
    rows_obj.pointers([(label, index, f'boom_layout{cid}'), (label, index + 8, f'boom_t{cid}')])
    return dict(type_id=cid, type_capacity=cid + 1, runtime_rows=count, layout_verified=True)


def dispatch_prefixes(obj, tables, *, appended):
    """Compare old receiver rows including relocations, independent of COFF symbol indices."""
    ranges, digests, prefixes, headers = {}, {}, {}, set()
    for table in tables:
        tid, old = table['id'], table['old_rows']
        label = f'boom_batch_vtable{tid}'
        n = old + (len(table['appended']) if appended else 0)
        require(old >= 0 and tid not in digests, 'Invalid receiver interval')
        section, pos = obj.location(label, 40 + 16 * n)
        require(unpack_from('<4IQ', obj.bytes(section, pos, 24)) == (0x56445350, 1, n, 0, 0),
                'Wrong receiver table header')
        end = pos + 40 + 16 * old
        digests[tid] = sha256(obj.bytes(section, pos + 16, end - pos - 16))
        prefixes[tid] = end
        ranges.setdefault(section['id'], []).append((pos, pos + 40 + 16 * n, tid))
    for sid, intervals in ranges.items():
        intervals.sort()
        starts = [start for start, _, _ in intervals]
        require(all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:])), 'Overlapping receiver tables')
        last = {}
        for at, kind, width, target in obj.relocations(obj.sections[sid]):
            index = bisect_right(starts, at + width - 1) - 1
            if index < 0:
                continue
            start, end, tid = intervals[index]
            if at >= end:
                continue
            offset = at - start
            name = target[0]
            require((kind, width) == (1, 8) and at + width <= end and at > last.get(tid, -1)
                    and (offset in (16, 24) or (offset >= 48 and offset % 16 == 0)), 'Invalid receiver relocation')
            last[tid] = at
            if offset == 16:
                # ML64 retains some row labels as static COFF symbols. Both forms must
                # point at the first byte following this very header in the same section.
                require(target[:4] == (f'boom_batch_vrows{tid}', start + 40, sid, 0) and target[4] in (2, 3)
                        and (name in obj.public) == (target[4] == 2), 'Different receiver row label')
                headers.add(tid)
                digests[tid].update(bytes([target[4]]))
            else:
                require(target == obj.public.get(name, (name, 0, 0, 0, 2)), 'Different receiver method symbol')
            if at < prefixes[tid]:
                digests[tid].update(pack('<I', offset) + name.encode('ascii') + b'\0')
    require(headers == digests.keys(), 'Missing receiver row address')
    return {tid: digest.hexdigest() for tid, digest in digests.items()}


def verify_dispatch(obj, review, record, previous):
    requests, tables = [], {}
    cid = record['type_id']
    require(review['receivers'] == [cid], 'Wrong callback type')
    before = dispatch_prefixes(previous, review['tables'], appended=False)
    require(before == dispatch_prefixes(obj, review['tables'], appended=True),
            'Changed existing receiver or dispatch target')
    for row in review['tables']:
        label = f"boom_batch_vtable{row['id']}"
        old = row['old_rows']
        extra, = row['appended']
        require(extra['receiver'] == cid and row['new_rows'] == old + 1 and label not in tables,
                'Inconsistent callback table extension')
        start = 40 + 16 * old
        require(unpack_from('<II', obj.data(label, start, 8)) == (cid, 0), 'Different receiver row')
        requests.extend([(label, 16, f"boom_batch_vrows{row['id']}"),
                         (label, start + 8, f"boom_m{extra['target']}")])
        tables[label] = dict(extra, previous_rows=old, prefix_sha256=before[row['id']])
    require(sum(e['target'] == record['methods'][-1]['id'] for e in tables.values()) >= 1,
            'Missing callback bridge target')
    obj.pointers(requests)
    return tables
