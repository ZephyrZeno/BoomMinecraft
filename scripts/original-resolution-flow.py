"""Check partial method emission against original bytecode and exception edges."""
from collections import Counter
from hashlib import sha256
import importlib.util
from pathlib import Path
import re


_spec = importlib.util.spec_from_file_location('resolution_flow_reader',
                                               Path(__file__).with_name('verify-translation-ir.py'))
RAW = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(RAW)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def resolution_key(op):
    code, operand = op['opcode'], op['operand']
    if code == 185:
        return code, operand['Interface']['constant']
    if code in (18, 19) or 178 <= code <= 184:
        return code, operand['Constant']
    return None


def reachable(method):
    """Replay the verifier's normal and exceptional successors for linkage failures.

    A missing member owner prevents normal fallthrough. A null checkcast or
    instanceof can succeed without class resolution, so this proof accepts
    only class literals and member references as terminal resolution failures.
    """
    body = bytes.fromhex(method['Code_hex'])
    require(body and sha256(body).hexdigest() == method['Code_SHA256'], 'Resolution Code differs')
    ops = {op['pc']: op for op in RAW.stream(body)}
    handlers = method.get('original_handlers')
    require(isinstance(handlers, list) and all({'start', 'end', 'target', 'catch_type'} <= h.keys()
            and h['start'] in ops and (h['end'] in ops or h['end'] == len(body))
            and h['start'] < h['end'] and h['target'] in ops for h in handlers),
            'Incomplete caller exception table')
    bindings, counts = {}, Counter()
    for binding in method['bindings']:
        if binding['kind'] != 'missing_class_resolution':
            continue
        op, cp = key = binding['opcode'], binding['constant']
        require((178 <= op <= 185 or (op in (18, 19) and binding.get('descriptor') == binding.get('protocol')))
                and 0 < cp <= 65535 and binding['implemented'] is False
                and binding['caller_class'] == method['Class'] and binding['caller_method'] == method['UID']
                and binding.get('protocol') and binding.get('descriptor')
                and binding['label'] == f"boom_batch_missing_class_{method['Class']}_{cp}_{op}"
                and bindings.setdefault(key, binding) == binding, 'Wrong terminal resolution binding')
        counts[key] += 1
    require(bindings and counts == Counter(k for k in map(resolution_key, ops.values()) if k in bindings),
            'Incomplete caller resolution operands')
    edges, terminals = {}, {}
    for pc, op in ops.items():
        code = op['wide_opcode'] or op['opcode']
        require(code not in (168, 169, 201), 'Legacy subroutine requires a separate proof')
        key = resolution_key(op)
        if key in bindings:
            terminals[pc] = bindings[key]
            successors = set()
        else:
            successors = set(RAW.successors(op, len(body)))
            require(successors <= ops.keys(), 'Branch target outside original instructions')
        successors.update(h['target'] for h in handlers if h['start'] <= pc < h['end'])
        edges[pc] = successors
    seen, pending = set(), [0]
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        op = ops[pc]
        require(pc in terminals or op['next'] < len(body)
                or op['opcode'] in (167, 170, 171, 172, 173, 174, 175, 176, 177, 191, 200),
                'Reachable execution falls off original Code')
        pending.extend(edges[pc] - seen)
    stops = {pc: binding for pc, binding in terminals.items() if pc in seen}
    require(stops and method['emitted_PCs'] == sorted(seen)
            and [r['pc'] for r in method.get('reference_maps', [])] == sorted(seen),
            'Incomplete caller control flow or reference maps')
    return [op for pc, op in ops.items() if pc in seen], stops


def check_emission(method, sites, text):
    """Match each reachable terminal and the actual MASM exception dispatcher."""
    live, stops = reachable(method)
    uid = method['UID']
    wanted = [dict(UID=uid, Class=method['Class'], PC=pc, label=b['label'], binding=b,
                   negative_proof_qualified=False) for pc, b in stops.items()]
    require(sites == wanted, 'Emitted resolution sites differ from reachable instructions')
    prefix = f'boom_m{uid}_body'
    labels = [int(n) for n in re.findall(rf'^{prefix}_L(\d+):\s*$', text, re.M)]
    refs = {int(n) for n in re.findall(rf'\b{prefix}_L(\d+)\b', text)}
    require(labels == [op['pc'] for op in live] and refs == set(labels),
            'Missing or external bytecode label')
    calls = []
    position = None
    for line in text.splitlines():
        if label := re.fullmatch(rf'{prefix}_L(\d+):', line):
            position = int(label[1])
        elif call := re.fullmatch(r'\s*call (boom_batch_missing_class_\d+_\d+_\d+)\s*', line):
            calls.append((position, call[1]))
    require(calls == [(pc, b['label']) for pc, b in stops.items()], 'Moved or missing terminal call')
    targets = sorted({h['target'] for h in method['original_handlers']} & refs)
    trigger = '    call boom_exception_match32\n'
    if not method['original_handlers']:
        require(trigger not in text and f'boom_handlers{uid} ' not in text, 'Unexpected exception table')
        return dict(UID=uid, reachable_PCs=labels, handler_targets=[], resolution_PCs=list(stops))
    start = text.find(trigger)
    end = text.find(prefix + '_unhandled:', start)
    require(start >= 0 and end > start and text.count(trigger) == 1, 'Missing exception dispatcher')
    region = text[start:end]
    pairs = re.findall(rf'^    cmp DWORD PTR \[rsp\+\d+\], (\d+)\n    je {prefix}_L(\d+)$', region, re.M)
    require([(int(tag), int(pc)) for tag, pc in pairs] == [(pc + 1, pc) for pc in targets]
            and region.count('    je ') == len(targets), 'Wrong exception handler dispatch')
    return dict(UID=uid, reachable_PCs=labels, handler_targets=targets, resolution_PCs=list(stops))


def original_code(sources, owner, method):
    uid, slot = method['UID'], method['declared_slot']
    raw = sources.raw(owner)
    original = raw.methods[slot]
    code = raw.code(original)
    require(owner['method_ids'][slot] == uid and raw.name == owner['name']
            and original['name'] == method['name'] and original['descriptor'] == method['descriptor']
            and original['access'] == method['access'] and code and code['bytes'].hex() == method['Code_hex']
            and code['handlers'] == method['original_handlers'], 'Original handler method changed')
    return code


def handler_table(sources, owner, method, text):
    """Resolve the entire original table, including rows for unreachable ranges."""
    uid = method['UID']
    code = original_code(sources, owner, method)
    throwable = sources.lookup('bootstrap', 'java/lang/Throwable')
    require(throwable and throwable['origin']['source_id'] == 'jdk:java.base', 'Missing bootstrap Throwable')
    rows = f'boom_handler_rows{uid}'
    result = (f".const\nALIGN 8\nboom_handlers{uid} DWORD 045584348h, 1, {len(code['handlers'])}, 0\n"
              f"    QWORD OFFSET {rows}, OFFSET boom_runtime_type_map, OFFSET boom_t{throwable['id']}\n"
              f"{rows} LABEL BYTE\n")
    for handler in code['handlers']:
        name = handler['catch_type']
        target = '0'
        if name is not None:
            cls = sources.lookup(owner['origin']['loader'], name)
            require(cls and (cls['id'] == throwable['id']
                    or throwable['id'] in sources.types[cls['id']]['ancestors']), 'Catch must resolve to Throwable')
            target = f"OFFSET boom_t{cls['id']}"
        result += (f"    DWORD {handler['start']}, {handler['end']}, {handler['target']}, 0\n"
                   f'    QWORD {target}\n')
    require(text.count('.const\n') == 1 and text.count(result + '.code\n') == 1,
            'Original handler table differs from replay')
    return result


def roots(units, provided):
    """Derive extra selector roots from paired objects, without claiming providers."""
    classes, methods, calls, literals = set(), set(), set(), set()
    for unit in units:
        require(unit['complete_COFF_equal'] is True, 'Paired replay object required')
        for name in set(unit['imports']) - provided:
            if match := re.fullmatch(r'boom_m(\d+)', name):
                methods.add(int(match[1]))
            elif match := re.fullmatch(r'boom_(?:class(\d+)|s(\d+)_\d+)', name):
                classes.add(int(match[1] or match[2]))
            elif re.fullmatch(r'boom_batch_call_\d+_\d+_(182|185)', name):
                calls.add(name)
            elif re.fullmatch(r'boom_batch_literal_load_\d+_\d+', name):
                literals.add(name)
            else:
                require(re.fullmatch(r'boom_batch_missing_class_\d+_\d+_\d+', name),
                        'Unclassified replay import ' + name)
    return dict(classes=sorted(classes), methods=sorted(methods), calls=sorted(calls), literals=sorted(literals))


def unresolved_calls(method, assembly, names):
    """Account for unselected imports at their live bytecode positions only."""
    uid, cid = method['UID'], method['Class']
    positions, missing = [], set(names)
    live, _ = reachable(method)
    for op in live:
        pc, opcode = op['pc'], op['opcode']
        if opcode in (182, 185):
            cp = resolution_key(op)[1]
            label = f'boom_batch_call_{cid}_{cp}_{opcode}'
            kinds = ('array_clone', 'virtual_dispatch')
        elif opcode in (18, 19):
            cp = op['operand']['Constant']
            label = f'boom_batch_literal_load_{cid}_{cp}'
            kinds = ('literal_resolution',)
        else:
            continue
        if label not in names:
            continue
        candidates = [b for b in method['bindings'] if b['label'] == label and b['opcode'] == opcode]
        require(candidates and all(b == candidates[0] for b in candidates), 'Conflicting replay call binding')
        b = candidates[0]
        require(b['kind'] in kinds and b['caller_class'] == cid and b['caller_method'] == uid
                and b['constant'] == cp and b['implemented'] is False, 'Changed replay call binding')
        prefix = f'boom_m{uid}_body_L'
        block = assembly.split(f'{prefix}{pc}:\n', 1)[-1].split('\n' + prefix, 1)[0]
        require(f'{prefix}{pc}:\n' in assembly and block.splitlines().count(f'    call {label}') == 1,
                'Replay call moved or absent')
        positions.append(dict(kind=b['kind'], symbol=label, class_id=cid, source_sha256=method['Class_SHA256'],
                              UID=uid, PC=pc, binding=b.copy(), reason='Replay requires a selected call provider'))
        missing.discard(label)
    require(not missing, 'Unmatched replay import')
    return positions
