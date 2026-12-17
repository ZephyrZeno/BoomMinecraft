"""Derive the two OSHI physical-memory WQL requests from selected original Java methods."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


spec = spec_from_file_location('processor_query', Path(__file__).with_name('jna-wbem-query.py'))
Q = module_from_spec(spec)
spec.loader.exec_module(Q)
require = Q.require
MATCHER = Q.KERNEL.with_name('jna_wbem_query_policy.asm.inc')
DRIVER = 'oshi/driver/windows/wmi/Win32PhysicalMemory'
COLUMNS = ('BANKLABEL', 'CAPACITY', 'SPEED', 'MANUFACTURER')
TABLE = 'Win32_PhysicalMemory'
VARIANTS = (('', 'SMBIOSMEMORYTYPE'), ('Win8', 'MEMORYTYPE'))


def _literal(symbol, text):
    require(symbol == {'StringUtf16': list(map(ord, text))}, 'Unexpected original WQL literal')


def _method(symbol, owner, name, descriptor):
    require(symbol == dict(Method=dict(owner=owner, name=name, descriptor=descriptor, interface=False)),
            'Different query method ' + name)


def _builder(row):
    symbols = row['symbols']
    for pc, text in ((15, 'SELECT '), (66, ' FROM '), (80, Q.LANGUAGE), (86, '\\\\'), (88, '\\\\\\\\')):
        _literal(symbols[str(pc)], text)
    _method(symbols['1'], Q.QUERY, 'getPropertyEnum', '()Ljava/lang/Class;')
    _method(symbols['4'], 'java/lang/Class', 'getEnumConstants', '()[Ljava/lang/Object;')
    for pc in ('25', '52'):
        _method(symbols[pc], 'java/lang/Enum', 'name', '()Ljava/lang/String;')
    builder = 'java/lang/StringBuilder'
    _method(symbols['17'], builder, '<init>', '(Ljava/lang/String;)V')
    _method(symbols['45'], builder, 'append', '(C)Ljava/lang/StringBuilder;')
    for pc in ('28', '55', '68', '75'):
        _method(symbols[pc], builder, 'append', '(Ljava/lang/String;)Ljava/lang/StringBuilder;')
    _method(symbols['72'], Q.QUERY, 'getWmiClassName', '()Ljava/lang/String;')
    _method(symbols['83'], builder, 'toString', '()Ljava/lang/String;')
    _method(symbols['90'], 'java/lang/String', 'replaceAll',
            '(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;')
    base = 'com/sun/jna/platform/win32/COM/Wbemcli$'
    _method(symbols['96'], base + 'IWbemServices', 'ExecQuery',
            '(Ljava/lang/String;Ljava/lang/String;IL' + base + 'IWbemContext;)L' + Q.ENUMERATOR + ';')
    ops = {op['pc']: op for op in row['ops']}
    require(ops[43]['opcode'] == 16 and ops[43]['operand'] == dict(Immediate=ord(','))
            and ops[39]['operand'] == dict(Branch=65) and ops[62]['operand'] == dict(Branch=35)
            and ops[59]['operand'] == dict(Increment=dict(local=4, amount=1))
            and ops[93]['operand'] == dict(Immediate=48)
            and [op['opcode'] for op in row['ops'][-4:]] == [16, 1, 182, 176],
            'Different property loop, query flags or context')


def _statement(driver, init, array, values, suffix, last):
    enum = DRIVER + '$PhysicalMemoryProperty' + suffix
    desc = 'L' + enum + ';'
    symbols = driver['symbols']
    require(symbols['0'] == dict(Class=Q.QUERY) and symbols['6'] == dict(Class=enum)
            and array['symbols']['1'] == dict(Class=enum), 'Wrong query or enum owner')
    _literal(symbols['4'], TABLE)
    _method(symbols['8'], Q.QUERY, '<init>', '(Ljava/lang/String;Ljava/lang/Class;)V')
    _method(symbols['22'], 'oshi/util/platform/windows/WmiQueryHandler', 'queryWMI',
            '(L' + Q.QUERY + ';)L' + Q.QUERY.removesuffix('Query') + 'Result;')
    fields = COLUMNS + (last,)
    initial = init['symbols']
    require([op['opcode'] for op in array['ops']] ==
            [8, 189] + [op for i in range(5) for op in (89, 3+i, 178, 83)] + [176]
            and [op['opcode'] for op in init['ops']] ==
            [op for i in range(5) for op in (187, 89, 18, 3+i, 183, 179)] + [184, 179, 177],
            'Changed enum construction or array order')
    for i, name in enumerate(fields):
        _literal(initial[str(4 + 13*i)], name)
        _method(initial[str(7 + 13*i)], enum, '<init>', '(Ljava/lang/String;I)V')
        field = dict(Field=dict(owner=enum, name=name, descriptor=desc))
        require(initial[str(13*i)] == dict(Class=enum) and
                initial[str(10 + 13*i)] == field == array['symbols'][str(6 + 6*i)],
                'Wrong enum field or property order')
    _method(initial['65'], enum, '$values', '()[' + desc)
    require(initial['68'] == values['symbols']['0'] ==
            dict(Field=dict(owner=enum, name='$VALUES', descriptor='[' + desc))
            and values['symbols']['6'] == dict(Class='[' + desc), 'Wrong cloned source array')
    _method(values['symbols']['3'], '[' + desc, 'clone', '()Ljava/lang/Object;')
    return 'SELECT ' + ','.join(fields) + ' FROM ' + TABLE


def qualify(rows, selected):
    """Use the original bytecode inventory. No statement text is read from a live process."""
    lookup = {(r['owner'], r['name']): r for r in rows}
    require(len(lookup) == len(rows) == len({r['uid'] for r in rows}) == 9, 'Incomplete query inventory')
    for r in rows:
        m = selected.get(str(r['uid']))
        require(m and all(m[k] == r[k] for k in ('name', 'descriptor', 'code_sha256'))
                and m['class_id'] == r['cls'] and m['source_sha256'] == r['class_sha256'],
                'Query method was not selected from the same original class')
    _builder(lookup[Q.QUERY, 'selectProperties'])
    statements = [Q.STATEMENT]
    for suffix, last in VARIANTS:
        enum = DRIVER + '$PhysicalMemoryProperty' + suffix
        statements.append(_statement(lookup[DRIVER, 'queryphysicalMemory' + suffix], lookup[enum, '<clinit>'],
                                     lookup[enum, '$values'], lookup[enum, 'values'], suffix, last))
    require(len(set(map(len, statements))) == 3, 'The assembly selector needs distinct lengths')
    return statements


def _word(label, text):
    return label + ' WORD ' + ','.join(repr(c) for c in text) + ',0\n'


def _memory_words(label, text):
    # Keep each MASM initializer short. LENGTHOF would count only the first row.
    units = [repr(c) for c in text] + ['0']
    data = ''.join(' WORD ' + ','.join(units[i:i+24]) + '\n' for i in range(0, len(units), 24))
    return label + data + f'{label}_units EQU ($ - {label}) / 2 - 1\n'


def project(shared, rows, selected):
    """Replace only the text comparison in the existing local, read-only query path."""
    statements = qualify(rows, selected)
    original = Q.KERNEL.read_text('utf8')
    start = original.index(' mov jqx_stage,10\n')
    end = original.index(' inc jqx_policies\n', start)
    check = original[start:end]
    header = _word('jqx_query', statements[0])
    marker = 'jqx_head QWORD 0\n.code\n'
    require(all(shared.count(part) == 1 for part in (header, marker, check))
            and 'jqx_match_query' not in shared and 'jqx_physical' not in shared and 'jqx_legacy' not in shared,
            'The original query gate must be present exactly once')
    data = _memory_words('jqx_physical', statements[1]) + _memory_words('jqx_legacy', statements[2])
    matcher = MATCHER.read_text('utf8')
    invoke = (' mov jqx_stage,10\n mov rcx,[rsp+64]\n call SysStringLen\n mov edx,eax\n'
              ' mov rcx,[rsp+64]\n call jqx_match_query\n test eax,eax\n jz jqx_retire\n')
    edits = [(header, header + data), (marker, marker + matcher), (check, invoke)]
    after = shared
    for before, new in edits:
        after = after.replace(before, new)
    restored = after
    for before, new in reversed(edits):
        require(restored.count(new) == 1, 'Ambiguous query projection')
        restored = restored.replace(new, before)
    require(restored == shared, 'Changed unrelated runtime code')
    return after, dict(statements=statements, language=Q.LANGUAGE, flags=48,
                       original_sha256=sha256(shared.encode()).hexdigest(),
                       projected_sha256=sha256(after.encode()).hexdigest(), linked=False, executed=False)
