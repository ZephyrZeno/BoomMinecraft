"""Lower the four methods of a captured Comparator to the Win64 Context32 ABI."""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import zipfile


spec = importlib.util.spec_from_file_location(
    'serial_source', Path(__file__).with_name('serializable-comparator-source.py'))
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
B = S._load('normal-lambda-ref-z-static-assembly')
L = S._load('verify-string-literal-module')
require, pc = S.require, B.BASE.pc_source


def literals(plan, metadata, index):
    """Reuse interned original strings, never allocate an auxiliary literal pool."""
    require(metadata['abi'] == 1 and metadata['entry_page_size'] == 256 and metadata['compact_strings']
            and metadata['root_cells'] == 2 * metadata['canonical_strings'], 'Unexpected original String pool')
    wanted = {tuple(map(ord, v)): v for v in S.serialized_strings(plan)}
    found = {}
    with zipfile.ZipFile(index) as z, z.open('canonical.jsonl') as data:
        for line in data:
            row = json.loads(line)
            value = wanted.get(tuple(row['utf16']))
            if value is None:
                continue
            require(value not in found and 0 <= row['id'] < metadata['canonical_strings']
                    and row['java_hash'] == L.java_hash(row['utf16']), 'Ambiguous or damaged canonical String')
            found[value] = row['id']
    require(len(set(found.values())) == len(found) == len(wanted), 'Missing or aliased canonical String')
    return [found[s] for s in S.serialized_strings(plan)]


def clone_contract(sources, plan, replay):
    """Bind the constructor's invokevirtual to the original Object[] array clone service."""
    member = plan['serialization_constructor']
    cls = sources.classes[member['class_id']]
    raw = sources.raw(cls)
    slot = cls['method_ids'].index(member['method'])
    code = raw.code(raw.methods[slot])['bytes']
    require(cls['name'] == S.PAYLOAD and member['name'] == '<init>' and member['descriptor'] == S.PAYLOAD_CTOR
            and member['code_sha256'] == hashlib.sha256(code).hexdigest()
            and replay['Class'] == cls['id'] and replay['UID'] == member['method']
            and replay['declared_slot'] == slot and replay['Class_SHA256'] == cls['origin']['sha256']
            and replay['Code_hex'] == code.hex() and replay['Code_SHA256'] == member['code_sha256'],
            'Different original SerializedLambda constructor')
    invokes = [op for op in S.C.I.stream(code) if op['opcode'] == 182]
    require(len(invokes) == 1, 'Expected a single capture array clone')
    op = invokes[0]
    constant = op['operand']['Constant']
    array = sources.ty('bootstrap', '[Ljava/lang/Object;')
    require(raw.member(constant) == dict(owner=array['name'], name='clone', descriptor='()Ljava/lang/Object;',
                                         interface=False) and array['kind'] == 3,
            'Expected a clone of the full original Object[]')
    label = f"boom_batch_call_{cls['id']}_{constant}_182"
    expected = dict(label=label, kind='array_clone', caller_class=cls['id'], caller_method=replay['UID'],
                    constant=constant, opcode=182, resolved_method=None, descriptor='()Ljava/lang/Object;',
                    implemented=False, array_type=array['id'])
    require([b for b in replay['bindings'] if b['kind'] == 'array_clone'] == [expected]
            and {op['pc'], op['next']} <= set(replay['emitted_PCs']), 'Unverified replay clone call')
    return dict(label=label, caller_class=cls['id'], class_sha256=member['class_sha256'], constant=constant,
                opcode=182, descriptor=expected['descriptor'], array_type=array['id'],
                caller_methods=[replay['UID']], assembly_unit=0), op['pc']


def render_clone(contract):
    cid, cp = contract['caller_class'], contract['constant']
    label, ident = contract['label'], contract['array_type']
    require(all(type(n) is int and n >= 0 for n in (cid, cp, ident))
            and contract['opcode'] == 182 and contract['descriptor'] == '()Ljava/lang/Object;'
            and label == f'boom_batch_call_{cid}_{cp}_182', 'Wrong array clone identity')
    return f"""option casemap:none
EXTERN boom_array_clone:PROC
EXTERN boom_batch_array_clone_pool:BYTE
EXTERN boom_t{ident}:BYTE
.code
PUBLIC {label}
{label} PROC
 lea r8,boom_batch_array_clone_pool
 lea r9,boom_t{ident}
 jmp boom_array_clone
{label} ENDP
END
"""


def _once(text, before, after):
    require(text.count(before) == 1, 'Missing or ambiguous Context32 template instruction')
    return text.replace(before, after)


def _outer_methods(record, sources, ops):
    """Use the maintained allocation, reference guards and pending-exception paths."""
    ctor, factory, compare, _ = record['methods']
    field, = record['layout']['fields']
    template, guards = B._pending_template(dict(record, methods=record['methods'][:3]), sources)
    # The historical template uses a five-byte capture. This Class actually
    # uses aload_0 followed by a three-byte getfield. Use the decoded call PC.
    mid = compare['id']
    text = _once(template, pc(mid, 9), pc(mid, ops[2][4]['pc']))
    for method, stream in zip((ctor, factory, compare), ops[:3], strict=True):
        n = method['id']
        tail = f' jmp lambda_m{n}_done\n'
        text = _once(text, tail, pc(n, stream[-1]['pc']) + tail)
    for method, stream, position, insn in [
            (ctor, 0, 4, B.BASE.field_store(field)), (compare, 2, 1, B.BASE.field_load(field))]:
        text = _once(text, insn, pc(method['id'], ops[stream][position]['pc']) + insn)
    # Limit argument PC edits to the compare frame. The constructor and
    # factory also load from the same argv offsets.
    start = text.index(f'boom_m{mid}_body PROC FRAME\n')
    prefix, sam = text[:start], text[start:]
    for op in ops[2][2:4]:
        argument = B.BASE.argument_load(S.K.OBJECT, 8 * op['operand']['Local'])
        sam = _once(sam, argument, pc(mid, op['pc']) + argument)
    require(pc(ctor['id'], ops[0][1]['pc']) in prefix and pc(factory['id'], ops[1][3]['pc']) in prefix
            and f" call boom_m{record['contract']['implementation_member']['method']}\n" in sam
            and ' mov eax,eax\n mov QWORD PTR [rsp+320],rax\n' in sam,
            'Wrong original target, constructor PC or signed int cell width')
    return prefix + sam, guards


def _method_frame(code, record):
    """Share the checked receiver and balanced trace cleanup with the SAM."""
    _, _, compare, write = record['methods']
    old, new = compare['id'], write['id']
    start = code.index(f'.code\nPUBLIC boom_m{old}\n')
    head = code[start:code.index(pc(old, 1), start)]
    tail = code[code.index(f' jmp lambda_m{old}_done\n', start):]
    require(head.count(' call boom_object_check\n') == tail.count(' call boom_trace_leave\n') == 1
            and head.endswith(f' jz lambda_m{old}_throw\n') and tail.endswith(f'boom_m{old}_body ENDP\n'),
            'Changed generated instance-method ABI')
    def rename(part):
        return re.sub(rf'(?<=m){old}(?!\d)|(?<=method){old}(?!\d)', str(new), part)
    # The stack error reports a numeric method ID in addition to named labels.
    tail = _once(tail, f' mov DWORD PTR [rbx+8],{old}\n', f' mov DWORD PTR [rbx+8],{new}\n')
    return rename(head), rename(tail)


def _write_replace(code, record, instructions, string_ids, array_id):
    """Marshal this and ten Java arguments. The activation owns argv cells 64..191."""
    head, tail = _method_frame(code, record)
    mid = record['methods'][3]['id']
    ctor = record['contract']['serialization_constructor']
    host = record['contract']['host']['class_id']
    field, = record['layout']['fields']
    require(len(string_ids) == 7 and all(type(n) is int and 0 <= n <= 0xffffffff for n in string_ids)
            and string_ids[0] == string_ids[3] and string_ids[2] == string_ids[6],
            'Invalid canonical string IDs')
    parts = [head]
    def mark(i):
        parts.append(pc(mid, instructions[i]['pc']))

    def call(label, *, pointer=False):
        parts.append(f' call {label}\n cmp DWORD PTR [rbx],0\n jne lambda_m{mid}_throw\n'
                     f' cmp QWORD PTR [rbx+16],0\n jne lambda_m{mid}_throw\n')
        if pointer:
            parts.append(f' test rax,rax\n jz lambda_m{mid}_bad\n')

    mark(0)
    parts.append(f" lea rcx,boom_class{ctor['class_id']}\n mov rdx,rbx\n")
    call('boom_class_ensure32')
    parts.append(f" mov rcx,QWORD PTR [boom_heap_ptr]\n lea rdx,boom_layout{ctor['class_id']}\n mov r8,rbx\n")
    call('boom_object_new', pointer=True)
    parts.append(' mov QWORD PTR [rsp+64],rax\n')
    mark(2)
    parts.append(f' mov rcx,rbx\n lea rdx,boom_java_class_pool\n mov r8d,{host}\n')
    call('boom_java_class_load', pointer=True)
    parts.append(' mov QWORD PTR [rsp+72],rax\n')
    for i in range(3, 11):
        mark(i)
        slot = 64 + 8 * (i - 1)
        if i == 6:
            parts.append(f' mov QWORD PTR [rsp+{slot}],6\n')
            continue
        literal = string_ids[i - 3 if i < 6 else i - 4]
        parts.append(f' mov rcx,rbx\n lea rdx,boom_java_string_literal_pool\n mov r8d,{literal}\n')
        call('boom_java_string_literal', pointer=True)
        parts.append(f' mov QWORD PTR [rsp+{slot}],rax\n')
    mark(12)
    parts.append(' mov QWORD PTR [rsp+152],1\n mov rcx,QWORD PTR [boom_heap_ptr]\n lea rdx,[rsp+152]\n'
                 f' lea r8,boom_t{array_id}\n mov r9d,1\n mov QWORD PTR [rsp+32],rbx\n')
    call('boom_typed_multi_new', pointer=True)
    parts.append(' mov QWORD PTR [rsp+144],rax\n mov QWORD PTR [rsp+152],rax\n mov QWORD PTR [rsp+160],0\n')
    mark(16)
    parts.append(B.BASE.field_load(field) + ' mov QWORD PTR [rsp+168],rax\n')
    mark(17)
    parts.append(' mov rcx,rbx\n lea rdx,[rsp+152]\n lea r8,boom_runtime_type_map\n mov r9d,2\n')
    call('boom_covariant_array')
    mark(18)
    parts.append(' mov rcx,rbx\n lea rdx,[rsp+64]\n')
    call(f"boom_m{ctor['method']}")
    mark(19)
    parts.append(' mov rax,QWORD PTR [rsp+64]\n mov QWORD PTR [rsp+320],rax\n')
    parts.append(tail)
    return ''.join(parts)


def render(sources, selection, stop, namespace, mirror, record, replay):
    """Check the generated source again before emitting unlinked assembly."""
    expected, blob = S.record(sources, selection, stop, namespace, mirror, record['class_file']['path'])
    require(record == expected and Path(record['class_file']['path']).read_bytes() == blob,
            'Generated class, field/slot layout or reserved identity differs')
    p = record['contract']
    ops = S.verify(blob, p)
    meta = sources.summary['string_literals']
    ids = literals(p, meta, S.C.S.checked(meta['index']))
    clone, clone_pc = clone_contract(sources, p, replay)
    code, guards = _outer_methods(record, sources, ops)
    code += _write_replace(code, record, ops[3], ids, clone['array_type'])
    cid = record['type_id']
    failure, bank = f'boom_lambda_failure_root{cid}', f'boom_comparator_failure_roots{cid}'
    code = _once(code, f'PUBLIC {failure}\n{failure} QWORD ?\n', '')
    storage = (f'option casemap:none\n.data?\nALIGN 8\nPUBLIC {bank}\n{bank} QWORD 1 DUP(?)\n'
               f'PUBLIC {failure}\n{failure} EQU {bank}+0\nEND\n')
    # Determine externals from the actual MASM, including data and the private initializer.
    symbols = set(re.findall(r'\bboom_\w+', code))
    defined = set(re.findall(r'^(boom_\w+) (?:PROC|LABEL|DWORD|QWORD)\b', code, re.M))
    defined.update(re.findall(r'^(boom_\w+):$', code, re.M))
    procs = set(re.findall(r'^ (?:call|jmp) (boom_\w+)$', code, re.M))
    imports = sorted(symbols - defined)
    require(failure in imports and f"boom_m{p['implementation_member']['method']}" in imports
            and f"boom_m{p['serialization_constructor']['method']}" in imports,
            'Missing original or failure-root dependency')
    header = ''.join(f"EXTERN {s}:{'PROC' if s in procs else 'BYTE'}\n" for s in imports)
    return dict(code='option casemap:none\n' + header + code + 'END\n', failure_storage=storage,
                array_clone=render_clone(clone), clone_contract=clone, clone_PC=clone_pc,
                failure_root_span=dict(symbol=bank, count=1), string_ids=ids, pending_guards=guards,
                imports=imports, method_PCs=[[op['pc'] for op in stream] for stream in ops],
                runtime_installed=False, execution_inferred=False)
