"""Match fresh Java method pairs to guarded COFF files before the server link.

A diagnostic can export an entry with the same name as a translated method.
Derive owners from the new method groups only, then give both expected symbols
per method to native-link-symbols.verify for the full object inventory.
"""
import re


_METHOD = re.compile(r'boom_m(0|[1-9][0-9]*)(_body)?')


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _ids(values):
    ids = list(values)
    _require(all(type(i) is int and 0 <= i < 0xffffffff for i in ids)
             and len(ids) == len(set(ids)), 'Invalid or duplicate method ID')
    return set(ids)


def verify(components, original_ids, generated_ids, *, checked, link_symbols, stack_helper):
    """Return exact entry and body owners for mixed original and generated batches."""
    originals, generated = _ids(original_ids), _ids(generated_ids)
    _require((originals or generated) and originals.isdisjoint(generated),
             'Expected disjoint method ranges with at least one method')
    expected = originals | generated
    owners, counts, paths = {}, {}, set()
    for unit in components:
        role = unit['role']
        obj = unit['object']
        path = obj['path'].casefold()
        _require(unit.get('previous') is None and path not in paths and role not in counts,
                 'Expected distinct new components')
        paths.add(path)
        other = unit['canonical_object']
        _require(unit['complete_COFF_equal'] and path != other['path'].casefold(),
                 'Expected an independent assembly pair')
        exports, imports = link_symbols(checked(obj))
        _require(link_symbols(checked(other)) == (exports, imports),
                 'Assembly pair has different linkage')
        entries, bodies = set(), set()
        for symbol in exports:
            match = _METHOD.fullmatch(symbol)
            if match:
                (bodies if match[2] else entries).add(int(match[1]))
        _require(entries == bodies and entries <= expected,
                 'Unpaired or unexpected Java method')
        counts[role] = len(entries)
        sites = unit.get('policy', {}).get('sites', 0)
        _require(type(sites) is int and sites == len(entries)
                 and (stack_helper in imports) == bool(entries),
                 'Stack guard coverage differs from the owned methods')
        if entries:
            raw_exports, raw_imports = link_symbols(checked(unit['raw_object']))
            _require(exports == raw_exports and stack_helper not in raw_imports
                     and imports == raw_imports | {stack_helper},
                     'Stack projection changed method linkage')
        for uid in sorted(entries):
            entry = f'boom_m{uid}'
            _require(entry not in owners, 'Duplicate method owner')
            owners[entry] = owners[entry + '_body'] = obj
    _require(len(owners) == len(expected) * 2, 'Missing translated method owner')
    return dict(required_owners=owners, sites_by_role=counts, sites=sum(counts.values()),
                original_methods=len(originals), generated_methods=len(generated))
