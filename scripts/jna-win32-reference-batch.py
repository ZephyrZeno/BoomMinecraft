"""Follow an observed Win32 ByReference constructor through the original class directory.

Selecting a previously absent value class also exposes its other constructors
to reflection. Include those methods before compiling and preserve separate
lists for pending methods and new class states.
"""
import importlib.util
from pathlib import Path


_spec = importlib.util.spec_from_file_location(
    'win32_reference_methods', Path(__file__).with_name('jna-reference-constructor-batch.py'))
BASE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(BASE)
require = BASE.require
PACKAGE = 'com/sun/jna/platform/win32'


def _value_constructors(sources, cls, records, disabled, selected, loader):
    """Resolve the constructor slots of a class not yet selected by the server."""
    require(cls['origin']['loader'] == loader and cls['name'].rpartition('/')[0] == PACKAGE
            and not cls['origin'].get('generated'), 'Expected an original Win32 value class')
    for slot, uid in enumerate(cls['method_ids']):
        if uid not in records:
            continue
        index, row = records[uid]
        require(row['owner'] == cls['id'] and row['slot'] == slot,
                'Constructor directory disagrees with the value class')
        if index in disabled or not row['available']:
            continue
        item, _, body = BASE.CODE._method(sources, cls, slot, selected)
        require(row['target_emitted'] and body and not item['already_selected_Code']
                and item['name'] == '<init>' and not item['access'] & 0x508
                and item['descriptor'] == row['descriptor']
                and item['origin']['sha256'] == row['source_sha256']
                and item['Code_SHA256'] == row['code_sha256'], 'Different value constructor')
        yield item, index


def prepare(sources, selection, pending, directory, update, stop, *, limit=512):
    """Start with a real pending Win32 constructor and expand all selected siblings."""
    require(type(limit) is int and 0 < limit <= 4096 and selection['dispatch_rows_pruned'] is False
            and stop['verified'] and stop['constructor_pending'] and stop['next_is_original_Java_Code_gap']
            and pending['verified'] and pending['diagnostic_only'] and pending['provided_Java_methods'] == 0
            and pending['Context_kind'] == 20 and pending['Context_PC'] == 0
            and pending['Context_UID_from_original_declaration'] and update['verified'],
            'Expected a pending original constructor')
    target = stop['target']
    first, loader = target['UID'], target['origin']['loader']
    require(stop['failures'] and all((r['kind'], r['PC'], r['UID']) == (20, 0, first)
                                     for r in stop['failures']), 'Different observed constructor')
    states = {r['class_id']: r['source_sha256'] for r in selection['selected_classes']}
    records = {r['method']: (i, r) for i, r in enumerate(directory['records'])}
    rows = {r['UID']: r for r in pending['rows']}
    require(len(records) == len(directory['records']) and len(rows) == len(pending['rows'])
            and len(states) == len(selection['selected_classes']), 'Ambiguous initial selection')
    parent = sources.lookup(loader, BASE.PARENT)
    require(parent and parent['origin']['loader'] == loader
            and states.get(parent['id']) == parent['origin']['sha256'], 'Missing original ByReference class')
    available, disabled = set(update['pending_method_UIDs']), set(update['retained_disabled_indices'])
    selected = selection['selected_methods']

    def original(row):
        return BASE._constructor(sources, row, records, available, disabled, states, selected)

    siblings, slots = {}, {}
    for uid, row in rows.items():
        if row['Class'] not in states or row['descriptor'] != '()V':
            continue
        cls = sources.classes[row['Class']]
        if (cls['origin']['loader'] == loader and cls['superclass'] == BASE.PARENT
                and cls['name'].rpartition('/')[0] == PACKAGE):
            siblings[uid], slots[uid] = original(row)
    require(siblings.get(first) == target and slots[first] == stop['slot'], 'Different Win32 default constructor')
    others = sorted(siblings.keys() - {first})
    seeds = [siblings[i] for i in [first, *others]]
    classes, extra = {}, {}
    while True:
        batch = BASE._expand(sources, selection, seeds, limit)
        methods = batch['original_method_roots']
        newly_needed = sorted({m['ClassID'] for m in methods} - states.keys() - classes.keys())
        if not newly_needed:
            break
        for cid in newly_needed:
            cls = sources.classes[cid]
            require(cls['id'] == cid and cid in update['pending_Class_IDs'],
                    'Missing pending class initialization record')
            classes[cid] = cls['origin']['sha256']
            for item, index in _value_constructors(sources, cls, records, disabled, selected, loader):
                uid = item['UID']
                require(uid not in slots and uid not in available and uid not in rows,
                        'Class and method cannot both be pending')
                extra[uid] = item
                slots[uid] = index
                seeds.append(item)
        require(len(seeds) <= limit, 'Too many value constructors')
    for method in methods:
        uid, cid = method['UID'], method['ClassID']
        require(method['origin']['loader'] == loader
                and states.get(cid, classes.get(cid)) == method['origin']['sha256'],
                'Method has no matching original class')
        if method['name'] != '<init>':
            continue
        if cid in states:
            require(uid in rows and rows[uid]['Class'] == cid, 'Expected a pending reference constructor')
            item, slots[uid] = original(rows[uid])
        else:
            require(uid in extra, 'Missing value constructor')
            item = extra[uid]
        require(method == dict(item, owner=item['Class'], loader=loader), 'Different constructor body')
    require(set(slots) == {m['UID'] for m in methods if m['name'] == '<init>'},
            'Incomplete reflection coverage')
    batch.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                 observed_method_id=first, sibling_default_ids=others, constructor_slots=slots,
                 required_class_ids=sorted(classes), value_constructor_ids=sorted(extra))
    return batch
