"""Verify a complete proposed COFF inventory for a generated callback before metadata installation.

The candidate is deliberately kept separate from the live development image.
No LINK command is produced until the class, dispatch and root metadata agree.
"""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re


spec = spec_from_file_location('increment_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
GUARDS = B._load('guarded-link-inputs')
LINK = B._load('native-link-symbols')
read, write, require, artifact, checked = B.read, B.write, B.require, B.artifact, B.checked


def retirement(text, diagnostic, replaced):
    """Require one observed factory and exact canonical method stops with a reversible edit."""
    label = diagnostic['canonical_symbol']
    methods = set(replaced) - {label}
    require(re.fullmatch(r'boom_batch_call_[0-9]+_[0-9]+_186', label) and label in replaced
            and len(replaced) == len(methods) + 1 and all(B.METHOD.fullmatch(m) for m in methods),
            'Unexpected factory or original replacements')
    writer = B.BANKS.ORDINARY
    after, changes = writer.retire(text, sorted(replaced), factories={label}, allowed_missing=set())
    row, = [r for r in changes['retired'] if r['ordinary_factory']]
    require(row['symbol'] == label and row['row'] == diagnostic['row']
            and row['old_Source'] == diagnostic['canonical_stop'] and writer.restore(after, changes) == text,
            'Mismatched observed factory owner')
    return after.encode('ascii'), changes


def pair_bank(folder, diagnostic, names, ml):
    owner = diagnostic['actual_owner']
    require(owner['role'] == B.BANKS.ORDINARY_BANK and owner['complete_COFF_equal']
            and owner['assembly']['digest']['sha256'] == owner['projected_sha256'], 'Different diagnostic input')
    raw = checked(owner['assembly']).read_bytes().decode('ascii')
    data, changes = retirement(raw, diagnostic, names)
    digest = sha256(data).hexdigest()
    path = folder / 'retirement'
    result = B.PAIR.build(checked(ml), path, data, expected_sha256=digest, reserve_bytes=1 << 30,
                          object_budget=owner['object']['digest']['size'] + (8 << 20))
    return dict(role=owner['role'], previous=owner['object'], object=artifact(path / 'actual.obj'),
                canonical_object=artifact(path / 'canonical.obj'), original_assembly=owner['assembly'],
                pair=write(path / 'pair.json', result), complete_COFF_equal=True,
                projected_sha256=digest, changes=changes)


def check_pair(unit, ml):
    pair = read(unit['pair'])
    require(unit['complete_COFF_equal'] and unit['projected_sha256'] == pair['projected_sha256']
            and pair['assembler_sha256'] == ml['digest']['sha256']
            and checked(unit['object']) != checked(unit['canonical_object'])
            and B.PAIR._normalized(checked(unit['object'])) == pair['normalized_sha256']
            == B.PAIR._normalized(checked(unit['canonical_object'])), 'Unconfirmed COFF pair')
    if 'assembly' in unit:
        require(artifact(checked(unit['assembly']))['digest']['sha256'] == unit['projected_sha256'],
                'Stale assembly projection')


def symbol_units(bank, trace, removed, additions):
    """Materialize large symbol sets only while verifying the whole link."""
    names, refs = B.COFF.link_symbols(checked(bank['previous']))
    require(removed <= names, 'Original diagnostic not physically installed')
    diagnostic_unit = dict(bank, exports=names - removed, imports=refs)
    names, refs = B.COFF.link_symbols(checked(trace['replaced_object']))
    delta = trace['symbol_delta']
    frame_unit = dict(trace, previous=trace['replaced_object'], exports=names | set(delta['exports']),
                      imports=refs | set(delta['imports']))
    return [diagnostic_unit, frame_unit, *additions]


def guard_plan(build, units, count):
    previous = read(build['guard_plan'])
    require(previous['objects'] == build['objects'] and previous['sites'] == build['guard_sites'],
            'Stale stack guard parent')
    changes = []
    for unit in units:
        row = dict(role=unit['role'], object=unit['object'], previous=unit.get('previous'))
        if 'guards' in unit:
            require(unit['guards']['projected_sha256'] == unit['projected_sha256']
                    and GUARDS.STACK.HELPER.decode('ascii') in unit['imports'], 'Wrong guard owner')
            row['policy'] = unit['guards']
        changes.append(row)
    plan = GUARDS.compose(previous, changes, required_roles={r['role'] for r in changes},
                          additions=[r['role'] for r in changes if r['previous'] is None])
    require(plan['sites'] == previous['sites'] + count, 'Incomplete proposed guard count')
    plan.pop('selection')
    return plan


def prepare(folder, build, stop, work, dispatch, factory):
    """Verify exact owners across all retained and proposed objects, including the entry and its DLL imports."""
    require(stop['verified'] and read(stop['actual_build']) == build and build['linked']
            and build['development_only'] and not build['actual_graph_installed']
            and dispatch['verified'] and factory['verified'] and factory['closure']['all_imports_resolved']
            and not factory['namespace_installed'] and not factory['linked'] and not dispatch['linked'],
            'Expected a complete unlinked factory proposal')
    ml = work['inputs'][1]
    require(ml == read(build['runtime_adaptation'])['assembler'], 'Wrong assembler')
    labels = factory['closure']['retire']
    diagnostic = stop['factories'][0]['diagnostic']
    require(build['objects'].count(diagnostic['actual_owner']['object']) == 1 and len(stop['factories']) == 1,
            'Missing diagnostic predecessor')
    bank = pair_bank(folder, diagnostic, labels, ml)
    trace = factory['trace']
    additions = factory['guarded_methods'] + dispatch['units'] + [
        dict(unit, guards=factory['guards']) if unit['role'] == 'factory' else unit
        for unit in factory['units']]
    for unit in [bank, trace, *additions]:
        check_pair(unit, ml)
    required = {name: trace['object'] for name in trace['symbol_delta']['exports']}
    for unit in additions:
        require(required.keys().isdisjoint(unit['exports']), 'Multiple proposed owners')
        required.update(dict.fromkeys(unit['exports'], unit['object']))
    require(set(labels) <= required.keys(), 'Missing diagnostic replacement')
    units = symbol_units(bank, trace, set(labels), additions)
    plan = guard_plan(build, units, len(factory['record']['methods']) + len(factory['guarded_methods']))
    old = read(build['closure'])
    command = checked(build['link_response']).read_text('utf8').splitlines()
    exports = [line[8:] for line in command if line.startswith('/EXPORT:')]
    require(old['verified'] and old['export_count'] == len(exports) and old['objects'] == len(build['objects'])
            and all(re.fullmatch(r'[A-Za-z_]\w*', e, re.ASCII) for e in exports), 'Invalid retained export list')
    result = LINK.verify(plan['objects'], build['libraries'], units, exports,
                         checked=checked, required_owners=required)
    require(result['verified'] and result['imports'] == old['imports']
            and result['entry_object'] == old['entry_object'] and result['definitions']
            == old['definitions'] + len(required) - len(labels), 'Unexpected whole-program symbol changes')
    print('proposed COFF inputs', result['objects'], 'changed', result['changed_units'],
          'guards', plan['sites'], 'metadata pending', flush=True)
    return dict(verified=True, parent=stop['actual_build'], retirement=bank, symbol_owners=required,
                guards=write(folder / 'proposed-guards.json', plan), coff=result,
                runtime_metadata_installed=False, **B.FLAGS)
