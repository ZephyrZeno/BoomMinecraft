"""Verify a reflected no-argument constructor with a single selected constructor call."""
from hashlib import sha256
import importlib.util
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location('simple_ctor_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FAMILY = load('original-constructor-family-linked')
CALLS = load('original-call-path-linked').CALLS
require = FAMILY.require
PENDING = 'boom_unselected_original_constructor_stop'


def plan(request, replay, selection, directory, update):
    """Match the original invokespecial operand to its selected target before linking."""
    require(request['verified'] and len(request['original_method_roots']) == 1
            and len(request['calls']) == 1 and not request['deferred_UIDs']
            and len(replay['original_methods']) == 1 and not replay['failed_methods'],
            'Expected one complete constructor with one call')
    root = request['original_method_roots'][0]
    method, call = replay['original_methods'][0], request['calls'][0]
    uid, target = root['UID'], call['target']
    code = bytes.fromhex(method['Code_hex'])
    require(method['UID'] == uid and method['Class'] == root['ClassID']
            and method['Class_SHA256'] == root['origin']['sha256']
            and method['Code_SHA256'] == root['Code_SHA256'] == sha256(code).hexdigest()
            and method['name'] == root['name'] == '<init>' and method['descriptor'] == root['descriptor'] == '()V'
            and not root['already_selected_Code'] and not method['original_handlers']
            and method['emitted_PCs'] == [0, 1, 4] and root['Code_length'] == len(code) == 5
            and code[:2] == b'\x2a\xb7' and code[-1] == 177, 'Unexpected constructor bytecode or identity')
    cp = int.from_bytes(code[2:4], 'big')
    member = call['member']
    require(target != uid and call['caller'] == uid and call['PC'] == 1 and call['opcode'] == 183
            and call['kind'] == 'selected' and cp == call['constant'] > 0 and not member['interface']
            and member['name'] == '<init>' and member['descriptor'] == '()V',
            'Expected a selected no-argument invokespecial')
    selected = selection['selected_methods']
    require(selected.get(str(uid)) == dict(class_id=root['ClassID'], name='<init>', descriptor='()V',
                source_sha256=method['Class_SHA256'], code_sha256=method['Code_SHA256']),
            'The selected method differs from the constructor')
    parent = selected.get(str(target))
    require(parent and parent['class_id'] == call['defining_class'] and parent['name'] == '<init>'
            and parent['descriptor'] == '()V' and uid in update['covered_UIDs'],
            'Missing selected parent or directory update')
    family = FAMILY.plan(directory, update, selected, update['covered_UIDs'])
    label = 'boom_m' + str(target)
    require(family == update['linked'], 'Constructor directory changed')
    return dict(uid=uid, target=target, family=family,
                symbols=sorted(set(family['symbols']) | {PENDING, label, label + '_body'}),
                call=dict(caller=uid, PC=1, end_PC=4, label=label))


def verify(image, symbols, materialization, model):
    """Require the immutable reflection record and the call in this object's code."""
    entries = FAMILY.verify(image, symbols, model['family'])
    uid, target = model['uid'], model['target']
    matched = [entry for entry in entries if entry['UID'] == uid]
    require(len(matched) == 1 and matched[0]['entry_RVA'] == symbols['boom_m' + str(uid)] != symbols[PENDING],
            'The pending stop is still selected')
    frames = {start for start, end, _ in image.frames if end > start}
    require(FAMILY.ENTRIES.instance_entry(image, symbols, target, 0, frames) == 'jump'
            and symbols['boom_m' + str(target)] != symbols[PENDING], 'Expected a direct parent constructor entry')
    body = symbols['boom_m' + str(uid) + '_body']
    require(any(start == body and end > start for start, end, _ in materialization['runtime_functions']),
            'Missing unwind information for the emitted constructor')
    calls = CALLS.verify(image, symbols, materialization, [model['call']])
    require(len(calls) == 1 and calls[0]['adapter_RVA'] == symbols[model['call']['label']],
            'Wrong linked constructor call')
    return dict(verified=True, entries=entries, original_calls=calls, executed=False)
