"""Qualify a null-to-reference static VarHandle.compareAndSet from original Code.

The site has no instance coordinate. A signature-polymorphic Void operand is
accepted only for a literal null. This planner does not publish a call stub or
change the current executable.
"""
from pathlib import Path
import importlib.util


spec = importlib.util.spec_from_file_location(
    'static_cas_caller', Path(__file__).with_name('original-entry-call-batch.py'))
CALL = importlib.util.module_from_spec(spec)
spec.loader.exec_module(CALL)
IR, require = CALL.IR, CALL.require
HANDLE = 'java/lang/invoke/VarHandle'
LOOKUP = 'java/lang/invoke/MethodHandles$Lookup'
STATIC = 'java/lang/invoke/VarHandleReferences$FieldStaticReadWrite'
OBJECT = 'Ljava/lang/Object;'
CALLBACK = '(L' + HANDLE + ';' + OBJECT * 2 + ')Z'


def _block(code, pc, pattern):
    ops = list(IR.stream(code['bytes']))
    matches = [i for i, op in enumerate(ops) if op['pc'] == pc]
    require(len(matches) == 1, 'Expected one original bytecode boundary')
    i = matches[0] + 1
    block = ops[max(0, i - len(pattern)):i]
    require([op['opcode'] for op in block] == pattern, 'Unexpected static handle creation or argument sequence')
    inner = {op['pc'] for op in block[1:]}
    for op in ops:
        require(op['opcode'] not in (168, 169, 170, 171, 201), 'Nonlinear control transfer requires separate analysis')
        operand = op['operand']
        if isinstance(operand, dict):
            require(operand.get('Branch') not in inner, 'Control transfer into static handle sequence')
    require(all(h['target'] not in inner for h in code['handlers']), 'Exception handler enters static handle sequence')
    return [op['operand'].get('Constant') if isinstance(op['operand'], dict) else None for op in block]


def _field(raw, ref, flags):
    rows = [f for f in raw.fields if f['name'] == ref['name'] and f['descriptor'] == ref['descriptor']]
    require(raw.name == ref['owner'] and len(rows) == 1 and rows[0]['access'] == flags
            and rows[0]['constant_value'] is None, 'Unexpected declaring class or static field properties')
    return rows[0]


def _method(sources, selected, cls, name, descriptor):
    require(cls and cls['origin']['loader'] == 'bootstrap' and cls['origin']['source_id'] == 'jdk:java.base',
            'Expected a locked java.base declaration')
    indices = [i for i, method in enumerate(sources.raw(cls).methods)
               if (method['name'], method['descriptor']) == (name, descriptor)]
    require(len(indices) == 1, 'Unique original declaration required')
    return CALL._method(sources, cls, indices[0], selected)


def _handle_target(raw, code, handle):
    writes = [op for op in IR.stream(code['bytes']) if op['opcode'] == 179
              and raw.member(op['operand']['Constant']) == handle]
    require(len(writes) == 1, 'Expected one static final handle initialization')
    lookup, owner, name, typ, find, _ = _block(code, writes[0]['pc'], [184, 18, 18, 18, 182, 179])
    require(raw.member(lookup) == dict(owner='java/lang/invoke/MethodHandles', name='lookup',
                                       descriptor='()L' + LOOKUP + ';', interface=False)
            and raw.member(find) == dict(owner=LOOKUP, name='findStaticVarHandle', interface=False,
                                         descriptor='(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)L' + HANDLE + ';'),
            'Original MethodHandles.lookup and findStaticVarHandle required')
    tag, text = raw.cp[name]
    require(tag == 8 and raw.class_name(owner) == raw.name, 'Same-class static field name required')
    target = dict(owner=raw.name, name=raw.text(text), descriptor='L' + raw.class_name(typ) + ';')
    _field(raw, target, 0x4a)  # private static volatile
    return target


def qualify(sources, selection, stop):
    require(stop['verified'] and stop['diagnostic'] and stop['caller'], 'Observed original invocation required')
    caller, context, diagnostic = stop['caller'], stop['original_Context'], stop['diagnostic']
    selected = selection['selected_methods']
    original = caller['original']
    cls = sources.classes[original['ClassID']]
    method, raw, code = _method(sources, selected, cls, original['name'], original['descriptor'])
    require(method == original and code and method['already_selected_Code'] and method['UID'] == context['UID']
            and caller['operation']['pc'] == context['PC'], 'Observed caller must equal the selected original Code')
    handle_cp, _, literal, factory_cp, cp = _block(code, context['PC'], [178, 1, 18, 184, 182])
    occurrences = [(uid, op) for uid, m in zip(cls['method_ids'], raw.methods, strict=True)
                   if (body := raw.code(m)) for op in IR.stream(body['bytes'])
                   if op['opcode'] == 182 and op['operand']['Constant'] == cp]
    require(occurrences == [(context['UID'], caller['operation'])] and raw.member(cp) == caller['member']
            and diagnostic['DWORDs'] == [diagnostic['row'], 3, cls['id'], context['UID'], cp, 182]
            and diagnostic['canonical_symbol'] == f"boom_batch_call_{cls['id']}_{cp}_182",
            'Single original CP use, diagnostic row and binding symbol must agree')
    handle = raw.member(handle_cp)
    _field(raw, handle, 0x1a)  # private static final
    require(handle['descriptor'] == 'L' + HANDLE + ';', 'Expected a static VarHandle')
    init, _, init_code = _method(sources, selected, cls, '<clinit>', '()V')
    require(init['already_selected_Code'] and init_code, 'Original class initializer must be selected')
    target = _handle_target(raw, init_code, handle)
    value = target['descriptor']
    require(raw.cp[literal][0] == 8 and raw.member(factory_cp)['descriptor'] == '(Ljava/lang/String;)' + value
            and not raw.member(factory_cp)['interface'] and raw.member(cp) == dict(
                owner=HANDLE, name='compareAndSet', descriptor='(Ljava/lang/Void;' + value + ')Z', interface=False),
            'Null expected value and exact new reference type required')
    declaration, _, body = _method(sources, selected, sources.lookup('bootstrap', HANDLE),
                                   'compareAndSet', '([Ljava/lang/Object;)Z')
    require(body is None and declaration['access'] == 0x191, 'Public final native varargs declaration required')
    callback, _, body = _method(sources, selected, sources.lookup('bootstrap', STATIC), 'compareAndSet', CALLBACK)
    require(body and callback['access'] == 8 and callback['already_selected_Code'],
            'Original static reference CAS implementation must be selected')
    label = 'boom_m' + str(callback['UID'])
    digests = selection['selected_function_sha256']
    require(all(isinstance(digests.get(sym), str) and len(digests[sym]) == 64 for sym in (label, label + '_body')),
            'Selected ASM entry and original Code body required')
    return dict(verified=True, original=method, initializer=init, handle=handle, target=target,
                provider=raw.member(factory_cp), site=caller['member'], pc=context['PC'], constant=cp,
                symbol=diagnostic['canonical_symbol'], expected_is_literal_null=True, declaration=declaration,
                callback=callback, destination=label, body_sha256=digests[label + '_body'],
                argv_slots=3, instance_coordinates=0, linked=False, executed=False, full_game_ready=False)
