"""Derive original compiler requests from an observed Class initialization stub.

Keep the physical stop, the last Java frame and the initializer dependencies
distinct. Related method bodies can be translated together without treating
them as executed or admitting their Class states.
"""
import hashlib
import importlib.util
from pathlib import Path
import re


def load(name):
    path = Path(__file__).with_name(name + '.py')
    spec = importlib.util.spec_from_file_location('initializer_stop_' + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


STATE = load('class-initializer-source')
DIAG = load('original-diagnostic-retirement-source')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def target(stop, observation, build, owner, text):
    require(stop['verified'] and observation['verified'] and build['verified']
            and stop['actual_build'] == observation['actual_build'] and stop['actual_PE'] == observation['actual_PE']
            and stop['actual_execution'] == observation['execution']
            and stop['original_Context'] == observation['original_Context']
            and stop['original_Context']['kind'] == 0xb001, 'Actual diagnostic context required')
    diagnostic = stop['diagnostic']
    row = observation['first_diagnostic_row']
    require(type(row) is int and row > 0 and diagnostic and diagnostic['row'] == row,
            'First observed diagnostic must match')
    words = diagnostic['DWORDs']
    require(len(words) == 6 and type(words[2]) is int and words[2] >= 0
            and words == [row, 5, words[2], 0, 0, 0], 'Expected an original Class initializer diagnostic')
    cid = words[2]
    name = f'boom_batch_initialize_{cid}'
    require(owner['role'] == 'remaining-original-diagnostics'
            and diagnostic['actual_owner'] == {key: owner[key] for key in ('role', 'assembly', 'object')}
            and build['objects'].count(owner['object']) == 1, 'Current physical diagnostic owner required')
    prefix = f'boom_diagnostic_row{row} DWORD '
    rows = re.findall(rf'^{prefix}([^\n]+)\n QWORD ([^\n]+)\n', text, re.M)
    require(rows == [(','.join(map(str, words)), diagnostic['pointers'])], 'Initializer row differs from assembly')
    matches = [m for m in DIAG.STUB.finditer(text) if m[1] == name or int(m[2]) == row]
    require(len(matches) == 1 and matches[0][1] == diagnostic['canonical_symbol'] == name
            and int(matches[0][2]) == row and matches[0][0] == diagnostic['canonical_stop'],
            'Expected a unique unchanged initializer stub')
    return cid


def requests(sources, selection, states, cid):
    """Plan missing class state even when the target declares no <clinit>."""
    selected = {r['class_id'] for r in selection['selected_classes']}
    require(cid not in selected, 'A selected Class requires separate initialization analysis')
    done, visiting, retained = set(), set(), set()
    order, initializers, work, deferred = [], [], [], []

    def visit(ident):
        if ident in done:
            return
        if ident in selected:
            retained.add(ident)
            return
        require(ident not in visiting and ident in states, 'Unresolved or cyclic initializer dependency')
        visiting.add(ident)
        state = states[ident]
        cls = sources.classes[ident]
        require(cls['id'] == state['class_id'] == ident, 'Class ID differs')
        raw, _ = STATE.original_state(sources, cls, state)
        for parent in state['dependencies']:
            visit(parent)
        visiting.remove(ident)
        done.add(ident)
        order.append(ident)
        if state['initializer']:
            initializers.append(state['initializer']['method'])
        for mid, method in zip(cls['method_ids'], raw.methods, strict=True):
            if str(mid) in selection['selected_methods']:
                continue
            code = raw.code(method)
            if code is None:
                deferred.append(dict(class_id=ident, method_id=mid, access=method['access']))
                continue
            work.append(dict(class_id=ident, method_id=mid, class_sha256=cls['origin']['sha256'],
                             code_sha256=hashlib.sha256(code['bytes']).hexdigest(),
                             name=method['name'], descriptor=method['descriptor']))

    visit(cid)
    ids = {request['method_id'] for request in work}
    require(len(ids) == len(work) and 0 < len(ids) <= 4096, 'Unique bounded original Code batch required')
    # A class with no initializer still needs its JVM state and ordered
    # superclass dependencies. Never synthesize an initializer for it.
    require(set(initializers) <= ids, 'Every declared initializer needs its original Code')
    return dict(verified=True, target=cid, new_class_order=order, retained_dependencies=sorted(retained),
                original_initializers=initializers, requests=work, declarations_without_Code=deferred,
                runtime_admission_complete=False, linked=False, executed=False, full_game_ready=False)
