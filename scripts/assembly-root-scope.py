"""Read the live assembly root directory before extending a generated class.

The snapshot contains dynamic VM spans followed by literal-size provider
spans. A later class or provider can change either directory independently.
The caller binds all three assembly sources and the four linked QWORDs to
the same build. No previous generation's counters are used.
"""
import importlib.util
from pathlib import Path
import re


_spec = importlib.util.spec_from_file_location('snapshot_native_roots',
                                              Path(__file__).with_name('provider-native-roots.py'))
_ROOTS = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_ROOTS)
snapshot_allocation = _ROOTS.snapshot_allocation


COUNTERS = {
    'boom_selected_provider_root_span_count': 'selected_spans',
    'boom_selected_provider_root_cell_count': 'selected_cells',
    'boom_probe_static_root_count': 'ordinary_static_cells',
    'boom_java_class_root_count': 'Class_module_loader_cells',
}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def only(pattern, text, label):
    matches = list(re.finditer(pattern, text, re.M))
    need(len(matches) == 1, 'Missing or ambiguous ' + label)
    return matches[0]


def counter(text, label):
    row = only(r'^' + label + r' QWORD ([1-9]\d*)$', text, label)
    return int(row[1])


def selected_spans(entry):
    block = only(r'^boom_selected_provider_root_spans LABEL QWORD\n'
                 r'((?: QWORD OFFSET \w+,[1-9]\d*\n)+)'
                 r'PUBLIC boom_selected_provider_root_span_count$', entry, 'selected root directory')
    spans = [(name, int(size)) for name, size in re.findall(r'OFFSET (\w+),(\d+)', block[1])]
    need(len({s for s, _ in spans}) == len(spans), 'Duplicate selected root')
    need(counter(entry, 'boom_selected_provider_root_span_count') == len(spans)
         and counter(entry, 'boom_selected_provider_root_cell_count') == sum(n for _, n in spans),
         'Selected root directory totals differ')
    return spans


def snapshot_count(entry, selected):
    name = 'boom_provider_native_roots_full_snapshot'
    proc = only(r'^' + name + r' PROC FRAME\n([\s\S]*?)^' + name + r' ENDP$', entry, name)[1]
    frame = only(r'^ sub rsp,(\d+)\n \.allocstack \1$', proc, 'snapshot unwind frame')
    call = only(r'^ lea rcx,\[rsp\+48\]\n mov edx,([1-9]\d*)\n'
                r'(?: mov r8,r10\n mov r9d,r11d\n)?'
                r' call boom_provider_native_roots_snapshot\n add rsp,(\d+)\n ret\n\Z',
                proc, 'snapshot consumer')
    count = int(call[1])
    need(0 < len(selected) < count < 4096 and int(frame[1]) == int(call[2]) == 56 + 16 * count,
         'Root span count and stack bounds disagree')
    need(proc[:frame.end() + 1] == snapshot_allocation(int(frame[1])),
         'Missing, reordered or unexpected root snapshot probes')
    body = proc[frame.end():call.start()]
    prefix = only(r'\A\n \.endprolog\n(?: mov r10,rcx\n mov r11d,edx\n'
                  r' mov QWORD PTR \[rsp\+32\],r8\n)?', body, 'snapshot prologue')
    start = prefix.end()
    pointer_store = re.compile(r' lea rax,(\w+)\n mov QWORD PTR \[rsp\+(\d+)\],rax\n')
    dynamic_count = re.compile(r' mov rax,QWORD PTR \[(\w+)\]\n')
    # Consume every store in order. A correct total cannot hide the wrong
    # pointer, length, or slot in the middle of the table.
    dynamic = {}
    for i in range(count):
        pos = 48 + i * 16
        match = pointer_store.match(body, start)
        need(match and int(match[2]) == pos, 'Wrong root pointer slot')
        start = match.end()
        slot = f' mov QWORD PTR [rsp+{pos + 8}],'
        j = i - (count - len(selected))
        if j < 0:
            load = dynamic_count.match(body, start)
            need(load and match[1] not in dynamic, 'Missing or duplicate dynamic root')
            dynamic[match[1]] = load[1]
            start = load.end()
            store = slot + 'rax\n'
        else:
            symbol, cells = selected[j]
            need(match[1] == symbol and symbol not in dynamic, 'Provider root pointer differs')
            store = slot + str(cells) + '\n'
        need(body.startswith(store, start), 'Root count store differs')
        start += len(store)
    need(start == len(body), 'Unexpected trailing root stores')
    for pointer in ('boom_probe_static_roots', 'boom_java_class_roots'):
        need(dynamic.get(pointer) == pointer[:-1] + '_count', 'Wrong dynamic count for ' + pointer)
    return count


def read_scope(entry, dispatch, classes, linked):
    """Validate the linked counters and return the dimensions for proxy projection."""
    spans = selected_spans(entry)
    scope = dict(total_spans=snapshot_count(entry, spans), selected_spans=len(spans),
                 selected_cells=sum(size for _, size in spans),
                 ordinary_static_cells=counter(dispatch, 'boom_probe_static_root_count'),
                 Class_module_loader_cells=counter(classes, 'boom_java_class_root_count'))
    for symbol, key in COUNTERS.items():
        need(type(linked.get(symbol)) is int and linked[symbol] == scope[key],
             'Linked root counter differs for ' + symbol)
    return scope
