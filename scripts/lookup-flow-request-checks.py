"""Run per-field counterchecks against verified, read-only x64 MH call records."""
from pathlib import Path
import importlib.util


spec = importlib.util.spec_from_file_location('flow_history', Path(__file__).with_name('lookup-flow-history-source.py'))
HISTORY = importlib.util.module_from_spec(spec)
spec.loader.exec_module(HISTORY)
LINK = HISTORY.LINK
require = LINK.require


class ChangedRead:
    """Alter one byte in a temporary result, never in the mapped image."""

    def __init__(self, image, offset):
        self.base = image.base
        self.image = image
        self.offset = offset
        self.touched = False

    def at(self, address, size):
        raw = self.image.at(address, size)
        if not address <= self.offset < address+size:
            return raw
        changed = bytearray(raw)
        changed[self.offset-address] ^= 1
        self.touched = True
        return bytes(changed)


def index_sites(io, sources):
    pairs = {}
    for source in sources:
        table = io.read(source['new_BSPC'])
        for group in source['groups']:
            pending = {(r['caller'], r['CP']): r for r in group['requests']}
            require(len(pending) == len(group['requests']), 'Overlapping call requests')
            for slot in io.read(group['carrier'])['slots']:
                for site in slot['call_sites']:
                    key = (site['caller_type_id'], site['constant'])
                    label = site['label']
                    require(key in pending and label not in pairs, 'Missing or repeated request')
                    pairs[label] = site, pending.pop(key), table
            require(not pending, 'Request without an assigned slot')
    return pairs


def decode(image, symbols, row, binding):
    site, request, table = binding
    address = LINK.L._request(image, symbols, row['label'])
    reader = LINK.L._spread if request['full_user_argument_ids'] else LINK._empty
    info = reader(image, address, site, request, table)
    require(address == row['RVA'] and all(row[k] == v for k, v in info.items()),
            'Wrong physical binding')


def check(io, image, symbols, namespace, review, inventory, expected):
    """Replay the full source before and after checking every field in isolation."""
    table = io.read(review['new_BSPC'])

    def verify():
        return (LINK.verify(io, image, symbols, namespace, review)
                + HISTORY.verify(io, image, symbols, inventory, table))

    rows = verify()
    require(rows == expected and rows, 'Read-back differs from the selected PE')
    sites = index_sites(io, [review, *(io.read(b['review']) for b in inventory['batches'])])
    require(len(rows) == len(sites) and set(sites) == {r['label'] for r in rows} <= set(symbols),
            'Incomplete source and address inventory')
    cases = []
    for row in rows:
        label = row['label']
        fields = [('thunk', symbols[label], (0, 3)),
                  ('packet', row['RVA'], (0, 4, 8, 12, 16, 20, 24, 28, 32, 40, 48, 56)),
                  ('vector', row['vector_RVA'], range(0, 4*row['user_count'], 4))]
        decode(image, symbols, row, sites[label])
        for area, address, offsets in fields:
            for offset in offsets:
                changed = ChangedRead(image, address+offset)
                try:
                    decode(changed, symbols, row, sites[label])
                except ValueError as error:
                    require(changed.touched, 'Decoder rejected a different input')
                    cases.append(dict(caller=row['caller'], CP=row['CP'], area=area, offset=offset,
                                      reason=str(error)))
                else:
                    raise ValueError(f'Accepted changed {area} at {offset} for {label}')
                decode(image, symbols, row, sites[label])
    require(verify() == rows and len(cases) == sum(14+r['user_count'] for r in rows),
            'Incomplete field checks or changed baseline')
    return cases
