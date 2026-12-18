"""Bind native diagnostic entries to the Java callers actually emitted in a batch."""
from collections import Counter, defaultdict
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re


_spec = spec_from_file_location('native_diagnostic', Path(__file__).with_name(
    'original-native-call-declaration-diagnostic-source.py'))
N = module_from_spec(_spec)
_spec.loader.exec_module(N)
require = N.require
CALL = re.compile(r'^[ \t]*call[ \t]+(boom_m[0-9]+)[ \t]*$', re.MULTILINE)


def select(delta, frontiers, methods, procedures):
    """A global symbol lookup can point to a different, unselected caller.

    Keep each distinct caller and constant, including repeated instructions.
    Check direct calls per procedure before reducing to one stop per symbol.
    """
    targets = {row['symbol']: row for row in frontiers}
    require(delta['verified_unchanged_prefix_and_explicit_additions'] and targets
            and len(targets) == len(frontiers) and targets.keys() <= set(delta['new_diagnostic_symbols']),
            'Expected distinct new diagnostic entries')
    added = delta['source_map_additions']['selected_methods']
    require(len(added) == len(methods) and set(added) == {str(m['UID']) for m in methods},
            'Incomplete caller replay')
    found = defaultdict(list)
    for m in sorted(methods, key=lambda item: item['UID']):
        uid = m['UID']
        code = bytes.fromhex(m['Code_hex'])
        require(added[str(uid)] == dict(class_id=m['Class'], name=m['name'], descriptor=m['descriptor'],
                                       code_sha256=m['Code_SHA256'], source_sha256=m['Class_SHA256'])
                and m['Code_SHA256'] == sha256(code).hexdigest(), 'Different selected caller Class or Code')
        name = f'boom_m{uid}_body'
        body = procedures.get(name, '')
        require(body.startswith(name + ' PROC') and body.rstrip('\n').endswith(name + ' ENDP'),
                'Expected complete selected assembly body')
        calls = Counter(s for s in CALL.findall(body) if s in targets)
        bindings = {}
        for b in m['bindings']:
            symbol = b['label']
            if symbol not in targets:
                continue
            key = (b['opcode'], b['constant'])
            require(b['kind'] == 'native_declaration' and b['implemented'] is False
                    and b['opcode'] in (182, 184) and b['caller_method'] == uid and b['caller_class'] == m['Class']
                    and symbol == 'boom_m' + str(b['resolved_method'])
                    and b['resolved_method'] == targets[symbol]['method']['id']
                    and b['descriptor'] == targets[symbol]['method']['descriptor']
                    and bindings.setdefault(key, b) == b, 'Unexpected native binding')
        expected = Counter()
        if bindings:
            positions = defaultdict(list)
            for op in N.C.I.stream(code):
                if op['opcode'] in (182, 184):
                    positions[op['opcode'], op['operand']['Constant']].append(op['pc'])
            for key, binding in sorted(bindings.items()):
                pcs = positions[key]
                require(pcs, 'Missing native call instruction')
                symbol = binding['label']
                expected[symbol] += len(pcs)
                found[symbol].append((dict(targets[symbol], binding=binding), pcs))
        require(expected == calls, 'Native calls differ in the selected assembly body')
    require(found.keys() == targets.keys(), 'Missing selected caller for native declaration')
    return dict(found)


def qualify(sources, current, delta, frontiers, methods, procedures):
    """Recheck each witness against archived Class bytes and cached compiler bindings."""
    selected = select(delta, frontiers, methods, procedures)
    result, sites, refs = None, [], {}
    for i in range(max(map(len, selected.values()))):
        group = {s: rows[i] for s, rows in sorted(selected.items()) if i < len(rows)}
        part = N.qualify(sources, current, delta, [r for r, _ in group.values()])
        require(part['verified'] and part['diagnostic_only'] and not part['provided_methods_added']
                and not part['native_implementations_added'] and len(part['original_sites']) == len(group)
                and {s['symbol'] for s in part['original_sites']} == group.keys(), 'Missing original native site')
        for fact in part['original_sites']:
            row, pcs = group[fact['symbol']]
            require(fact['caller_Code_selected'] and fact['binding'] == row['binding'] and fact['PCs'] == pcs,
                    'Selected native instruction does not match the original Code')
            sites.append(fact)
        for ref in part['inputs']:
            require(refs.setdefault(ref['path'], ref) == ref, 'Changed native source input')
        if result is None:
            result = part
    return dict(result, selected_calls=sites, selected_instructions=sum(len(r['PCs']) for r in sites),
                inputs=[*refs.values(), N.A.artifact(__file__)])
