"""Batch structurally related default constructors without changing virtual dispatch."""
import importlib.util
from pathlib import Path


path = Path(__file__).with_name('original-entry-call-batch.py')
spec = importlib.util.spec_from_file_location('family_calls', path)
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
require = B.require


def discover(sources, selection, model, observed, *, max_methods=256):
    """Expand a verified no-argument constructor to compatible package peers.

    Every candidate must already have a Class state, a pending constructor
    definition and a closed chain of direct constructor calls. Selection of
    a sibling is speculative compilation only. It never implies execution.
    """
    require(type(max_methods) is int and max_methods > 0, 'Positive method limit required')
    require(observed['verified'] and not observed['execution_inferred']
            and len(observed['constructor_writes']) >= 2, 'Observed constructor required')
    first = observed['observed_constructor']
    require(first['name'] == '<init>' and first['descriptor'] == '()V'
            and all(hit['UID'] == first['UID'] for hit in observed['constructor_writes']),
            'Expected the observed default constructor')
    require(model['verified'] and model['diagnostic_only'] and model['provided_Java_methods'] == 0,
            'Expected a diagnostic constructor directory')
    pending = {r['UID']: r for r in model['rows']}
    require(len(pending) == len(model['rows']) and first['UID'] in pending, 'Invalid pending inventory')
    states = {r['class_id']: r['source_sha256'] for r in selection['selected_classes']}
    selected = selection['selected_methods']
    loader = first['origin']['loader']
    package = first['Class'].rpartition('/')[0]
    owner = sources.classes[first['ClassID']]
    parent_name = sources.raw(owner).parent
    parent = sources.lookup(loader, parent_name) if parent_name else None
    require(parent and parent['name'] == parent_name, 'Missing superclass')

    def related(cls):
        visited = set()
        while cls is not None:
            require(cls['id'] not in visited, 'Cyclic class hierarchy')
            visited.add(cls['id'])
            if cls['id'] == parent['id']:
                return True
            name = sources.raw(cls).parent
            cls = sources.lookup(cls['origin']['loader'], name) if name else None
        return False

    def declaration(row):
        cls = sources.classes[row['Class']]
        slot = row['slot']
        require(type(slot) is int and 0 <= slot < len(cls['method_ids'])
                and cls['method_ids'][slot] == row['UID'], 'Wrong constructor slot')
        item, _, code = B._method(sources, cls, slot, selected)
        require(code and not item['already_selected_Code'] and not item['access'] & 8
                and item['name'] == '<init>' and item['descriptor'] == row['descriptor']
                and row['symbol'] == 'boom_m' + str(item['UID']) and not row['Java_implementation_supplied']
                and item['ClassID'] == row['Class'] and item['Code_SHA256'] == row['original_Code_SHA256']
                and item['origin']['sha256'] == row['original_Class_SHA256']
                and item['origin']['sha256'] == states[cls['id']], 'Changed constructor identity')
        return item, code

    # Restrict the fast path to value loads, conversions, getstatic and
    # straight-line constructor delegation. The normal selector must still
    # validate every static access and actual machine import before linking.
    allowed = {*range(1, 18), *range(21, 46), *range(133, 148), 177, 178, 183}

    def eligible(plan):
        if plan['deferred_UIDs']:
            return False
        for edge in plan['calls']:
            if (edge['opcode'] != 183 or edge['kind'] not in ('selected', 'original-code')
                    or edge['member']['name'] != '<init>'):
                return False
        for item in plan['original_method_roots']:
            if item['UID'] not in pending or item['ClassID'] not in states:
                return False
            _, code = declaration(pending[item['UID']])
            ops = list(B.IR.stream(code['bytes']))
            if (code['handlers'] or not ops or ops[-1]['opcode'] != 177
                    or sum(op['opcode'] == 183 for op in ops) != 1
                    or any(op['opcode'] not in allowed or op['opcode'] == 177 for op in ops[:-1])):
                return False
        return True

    roots, covered = [], set()
    order = [first['UID'], *sorted(uid for uid in pending if uid != first['UID'])]
    for uid in order:
        row = pending[uid]
        if uid in covered or row['descriptor'] != '()V' or row['Class'] not in states:
            continue
        cls = sources.classes[row['Class']]
        if (cls['origin']['loader'] != loader or cls['name'].rpartition('/')[0] != package
                or cls['access'] & 0x600 or not related(cls)):
            continue
        item, _ = declaration(row)
        if uid == first['UID']:
            require(item == first, 'Different observed constructor')
        plan = B.discover_roots(sources, selection, [item], max_methods=max_methods)
        additions = {r['UID'] for r in plan['original_method_roots']} - covered
        if len(covered) + len(additions) <= max_methods and eligible(plan):
            roots.append(item)
            covered.update(additions)
        if len(covered) == max_methods:
            break
    require(roots and roots[0] == first, 'Observed constructor requires the general selector')
    batch = B.discover_roots(sources, selection, roots, max_methods=max_methods)
    require(not batch['deferred_UIDs'] and {r['UID'] for r in batch['original_method_roots']} == covered,
            'Incomplete constructor family')
    return dict(batch, observed_constructor=first, constructor_writes=observed['constructor_writes'],
                family_root_uids=[r['UID'] for r in roots], common_parent=parent['id'],
                execution_inferred=False)
