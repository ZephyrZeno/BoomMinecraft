"""Render source-bound support for captured, static-reference hidden Classes.

This pure renderer consumes a reserved namespace and compiler slot records. Each
record includes the actual emitter's ``bindings`` plus its method and call-site
models. Callers lock and verify those inputs before calling this API. No input
file, Java body, class identity, runtime registration or execution is created here.
"""
import re


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _integer(value, minimum, maximum, label):
    _require(type(value) is int and minimum <= value <= maximum, label)
    return value


def _symbol(value):
    _require(isinstance(value, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value),
             "Expected an explicit assembly identifier")
    return value


def _sha(value):
    _require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value),
             "Expected a locked SHA256")
    return value


def _byte_lines(label, data):
    return label + ' LABEL BYTE\n' + ''.join(
        ' BYTE ' + ','.join(map(str, data[i:i + 32])) + '\n'
        for i in range(0, len(data), 32))


def _reference_descriptor(descriptor):
    _require(isinstance(descriptor, str), "Method descriptor is absent")
    match = re.fullmatch(r"\(((?:Ljava/lang/Object;)+)\)Ljava/lang/Object;", descriptor)
    _require(match is not None, "Only nonempty Object parameters and Object result are supported")
    count = len(match[1]) // len('Ljava/lang/Object;')
    _require(count <= 31, "The current raw-argument domain is at most 32 references")
    return count


def _method_sha(method):
    value = method.get('code_sha256', method.get('original_code_sha256'))
    if 'original_code_sha256' in method:
        _require(value == method['original_code_sha256'], "Conflicting original Code hashes")
    return _sha(value)


def _validated_slots(namespace, compiler_slots):
    _require(namespace.get('flags') == 10 and namespace.get('initialize') == 1 and
             namespace.get('lookup_type') == 4925,
             "Only the verified flags10, initialized LambdaForm ClassData domain is supported")
    if isinstance(compiler_slots, dict):
        model = compiler_slots
        for key, value in [('definition_flags', 10), ('initialize', 1),
                           ('lookup_type_id', 4925), ('class_data_type_id', 4925)]:
            if key in model:
                _require(model[key] == value, "Compiler source domain differs: " + key)
        compiler_slots = model['slots']
    _require(isinstance(compiler_slots, list) and compiler_slots,
             "Explicit compiler slot records are required")
    reserved = namespace['slots']
    _require(len(reserved) == len(compiler_slots), "Namespace and compiler slot counts differ")
    compiled_by_type = {}
    for compiled in compiler_slots:
        typ = compiled['definition']['runtime_type_id']
        _require(typ not in compiled_by_type, "Duplicate compiler definition")
        compiled_by_type[typ] = compiled
    seen_types, seen_methods, seen_fields, seen_labels = set(), set(), set(), set()
    rows = []
    for slot in reserved:
        typ = _integer(slot['type_id'], 1, 0xffffffff, "Invalid runtime TypeID")
        _require(typ not in seen_types and slot['class_id'] == typ,
                 "Duplicate or inconsistent reserved Class identity")
        seen_types.add(typ)
        mirror = slot['class_mirror']
        _require(all(mirror.get(key) == value for key, value in dict(
            component=None, flags=3, loader=0, module=0, raw_access=0x30,
            major=65, superclass=4591, type_id=typ).items()),
            "Unsupported Class loader, module, hierarchy or access domain")
        _require(slot['layout'] == dict(abi=2, payload_bytes=0, reference_prefix=0, fields=[]),
                 "Only zero-instance-field hidden Classes are supported")
        source_sha = _sha(slot['source_sha256'])
        _require(namespace['class_file']['digest']['sha256'] == source_sha,
                 "Reserved Class source hash differs")
        compiled = compiled_by_type.get(typ)
        _require(compiled is not None, "Missing compiler definition")
        definition = compiled['definition']
        _require(definition['loader'] == 'bootstrap' and definition['loader_generation'] == 0 and
                 definition['class_data_present'] is True,
                 "Compiler definition loader or ClassData differs")
        methods = compiled['methods']
        declarations = slot['methods']
        _require(len(methods) == len(declarations) == 2, "Exactly invoke and clinit are supported")
        actual = {m['ordinal']: m for m in methods}
        declared = {m['ordinal']: m for m in declarations}
        _require(len(actual) == len(declared) == 2 and actual.keys() == declared.keys(),
                 "Duplicate or inconsistent method ordinals")
        _require([declared[i]['id'] for i in sorted(declared)] == definition['methods'],
                 "Reserved method UID sequence differs")
        named = {}
        for ordinal, method in actual.items():
            declaration = declared[ordinal]
            uid = _integer(method['method_uid'], 1, 0xffffffff, "Invalid method UID")
            _require(uid not in seen_methods and uid == declaration['id'] and
                     declaration['class_id'] == typ, "Duplicate or inconsistent method identity")
            seen_methods.add(uid)
            _require(all(method[key] == declaration[key] for key in ('name', 'descriptor', 'access')) and
                     _method_sha(method) == _sha(declaration['code_sha256']),
                     "Compiler method declaration or original Code differs")
            if 'code_length' in method:
                _require(method['code_length'] == declaration['code_length'], "Code length differs")
            _require(method['name'] not in named and method['access'] == 8,
                     "Unsupported or duplicate static method")
            named[method['name']] = method
        _require(set(named) == {'invoke', '<clinit>'}, "Unknown method shape")
        invoke, clinit = named['invoke'], named['<clinit>']
        _reference_descriptor(invoke['descriptor'])
        _require(clinit['descriptor'] == '()V' and clinit['clinit_uses_body_entry'] is True and
                 invoke['clinit_uses_body_entry'] is False, "Initializer body-entry contract differs")
        init_body = _symbol(compiled['initializer_body'])
        _require(init_body == f'boom_m{clinit["method_uid"]}_body', "Initializer is not the actual clinit body")
        field = slot['static_field']
        fid = _integer(field['id'], 1, 0xffffffff, "Invalid field UID")
        _require(fid not in seen_fields and definition['fields'] == [fid], "Duplicate or inconsistent field identity")
        seen_fields.add(fid)
        _require(all(field.get(key) == value for key, value in dict(
            index=0, name='_D_0', descriptor='Ljava/lang/invoke/LambdaForm;', access=0x18).items()),
            "Only the verified static final ClassData reference is supported")
        static = _symbol(compiled['static_symbol'])
        literal = _symbol(compiled['class_literal_symbol'])
        _require(static == f'boom_s{typ}_0' and literal == f'boom_derived_class_literal{typ}',
                 "Compiler static or self-literal symbol differs from the reserved definition")
        bindings = compiled['bindings']
        _require(isinstance(bindings, list) and bindings, "Actual emitter bindings are required")
        by_cp = {}
        for binding in bindings:
            cp = _integer(binding['constant'], 1, 65535, "Invalid bound CP index")
            _require(cp not in by_cp, "Duplicate emitter CP binding")
            by_cp[cp] = binding
        groups = {}
        for binding in bindings:
            groups.setdefault(binding['kind'], []).append(binding)
        _require(set(groups) <= {'ClassLiteral', 'OwnStaticField', 'NormalStatic',
                                'InstanceField', 'SignaturePolymorphic'}, "Unknown emitter binding domain")
        literals, statics, normals = [groups.get(key, []) for key in
                                      ('ClassLiteral', 'OwnStaticField', 'NormalStatic')]
        _require(len(literals) == len(statics) == len(normals) == 1, "Missing or extra ClassData bindings")
        _require(literals[0]['represented_type'] == typ and literals[0]['class_type'] == 4484 and
                 literals[0]['label'] == literal and statics[0]['field_id'] == fid and
                 statics[0]['declared_slot'] == 0, "Self-Class or static-field binding differs")
        _require(normals[0]['holder'] == 4972 and normals[0]['method_uid'] == 47111 and
                 normals[0]['declared_slot'] == 6 and normals[0]['code_sha256'] ==
                 '9015695a7d82b178377f8be44cb559db4e130e8023cbea89e12d01d230b95689',
                 "The verified original MethodHandles.classData binding is required")
        _require(all(b['storage_bytes'] == 8 for b in groups.get('InstanceField', [])),
                 "Primitive instance fields are outside this support domain")
        sites = compiled['call_sites']
        _require(isinstance(sites, list) and sites, "Explicit compiler call sites are required")
        polymorphic = {b['constant']: b for b in groups.get('SignaturePolymorphic', [])}
        _require(len(sites) == len(polymorphic), "Compiler call-site coverage differs")
        seen_cp = set()
        for site in sites:
            cp = _integer(site['constant'], 1, 65535, "Invalid call-site CP index")
            _require(cp not in seen_cp and cp in polymorphic, "Duplicate or unbound call site")
            seen_cp.add(cp)
            binding = polymorphic[cp]
            argc = _reference_descriptor(site['invocation_descriptor'])
            _require(site['mode'] == 2 and site['user_argument_count'] == argc and
                     site['raw_argument_count'] == argc + 1 and
                     site['user_parameter_type_ids'] == [4591] * argc and
                     site['return_type_id'] == 4591 and site['caller_type_id'] == typ,
                     "Unsupported mode, raw argument vector or return type")
            _require(binding['holder'] == 4941 and binding['declared_slot'] == 4 and
                     binding['declaration_uid'] == site['original_declaration_uid'] == 46746 and
                     binding['label'] == site['label'], "Original invokeBasic binding differs")
            label = _symbol(site['label'])
            _require(label not in seen_labels, "Duplicate compiler symbol")
            seen_labels.add(label)
            uses = site['occurrences']
            pcs = invoke.get('original_PC_sequence', invoke.get('original_pcs', []))
            _require(uses and all(use['method_ordinal'] == invoke['ordinal'] and
                     use['opcode'] == 182 and use['PC'] in pcs for use in uses),
                     "Call-site use is not an original invoke PC")
            _require(len({(u['method_ordinal'], u['PC']) for u in uses}) == len(uses),
                     "Duplicate original call-site occurrence")
        _require(seen_cp == polymorphic.keys(), "Missing original polymorphic call site")
        rows.append(dict(type_id=typ, source_sha=source_sha, invoke=invoke, clinit=clinit,
                         init_body=init_body, static=static, literal=literal, sites=sites))
    _require(seen_types == compiled_by_type.keys(), "Unreserved compiler definition")
    return rows


def definition_assembly(namespace, compiler_slots, epoch, token, root_symbol):
    """Return complete LF ClassData support ASM, with unchanged compiler bodies.

    ``namespace['slots']`` reserves identities. ``compiler_slots`` is its actual
    compiler slot list (or ``{'slots': list}``); attach each emission's ``bindings``
    to that slot. Methods are selected by declaration name, and every Site64 is
    emitted from ``call_sites``. The caller separately registers the contiguous
    two-cell-per-definition bank and performs ClassData-before-clinit publication.
    """
    epoch = _integer(epoch, 1, 0xffffffffffffffff, "Invalid source epoch")
    token = _integer(token, 1, 0xffffffffffffffff, "Invalid namespace token")
    root_symbol = _symbol(root_symbol)
    slots = _validated_slots(namespace, compiler_slots)
    procs = {'boom_class_ensure32', 'boom_java_class_load', 'boom_mhn_invoke_exact_external'}
    procs.update(s['init_body'] for s in slots)
    symbols = {'boom_java_class_pool', 'boom_java_class_roots', 'boom_runtime_type_map',
               'boom_heap_ptr', 'boom_mhn_method_pool', 'boom_layout4484', 'boom_layout4680',
               'boom_layout4925', 'boom_t4925', 'boom_t4591', 'boom_class4591',
               'boom_mhn_invoke_exact_pool'}
    _require(root_symbol not in procs | symbols and all(root_symbol not in
             {s['static'], s['literal'], f'boom_hidden_failure{s["type_id"]}'} |
             {site['label'] for site in s['sites']} for s in slots), "Root symbol collides")
    data = ['option casemap:none\n',
            ''.join('EXTERN ' + s + ':PROC\n' for s in sorted(procs)),
            ''.join('EXTERN ' + s + ':BYTE\n' for s in sorted(symbols)),
            f'.data?\nALIGN 8\nPUBLIC {root_symbol}\n{root_symbol} LABEL QWORD\n']
    for slot in slots:
        typ, static = slot['type_id'], slot['static']
        data.append(f'PUBLIC {static}\n{static} QWORD ?\nPUBLIC boom_hidden_failure{typ}\nboom_hidden_failure{typ} QWORD ?\n')
    for slot in slots:
        typ, literal, init_body = slot['type_id'], slot['literal'], slot['init_body']
        data.append(f'''.const
ALIGN 8
PUBLIC boom_layout{typ}
boom_layout{typ} DWORD 04F424A43h,2
 QWORD 0
 DWORD 0,0
ALIGN 8
PUBLIC boom_t{typ}
boom_t{typ} DWORD 054595045h,1,1,0
 QWORD OFFSET boom_t4591,OFFSET boom_derived_ancestors{typ}
 DWORD 1,0
boom_derived_ancestors{typ} QWORD OFFSET boom_t4591
.data
ALIGN 8
PUBLIC boom_class{typ}
boom_class{typ} DWORD 0434C4153h,2,0,0
 QWORD OFFSET boom_derived_initialize{typ}
 DWORD {typ},0
 QWORD 0,0,0,OFFSET boom_hidden_failure{typ}
.const
ALIGN 8
boom_hidden_source_binding{typ} DWORD 0544D4448h,1,{typ},2
''')
        data.append(_byte_lines(f'boom_hidden_Class_SHA{typ}', bytes.fromhex(slot['source_sha'])))
        data.append(_byte_lines(f'boom_hidden_invoke_Code_SHA{typ}', bytes.fromhex(_method_sha(slot['invoke']))))
        data.append(_byte_lines(f'boom_hidden_clinit_Code_SHA{typ}', bytes.fromhex(_method_sha(slot['clinit']))))
        data.append(f'''.code
boom_derived_initialize{typ} PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 lea rcx,boom_class4591
 mov rdx,rbx
 call boom_class_ensure32
 test eax,eax
 jnz boom_derived_initialize{typ}_done
 mov QWORD PTR [rsp+32],0
 mov rcx,rbx
 lea rdx,[rsp+32]
 call {init_body}
boom_derived_initialize{typ}_done:
 mov eax,DWORD PTR [rbx]
 add rsp,48
 pop rbx
 ret
boom_derived_initialize{typ} ENDP
PUBLIC {literal}
{literal} PROC FRAME
 .endprolog
 lea rdx,boom_java_class_pool
 mov r8d,{typ}
 jmp boom_java_class_load
{literal} ENDP
''')
        for site in slot['sites']:
            cp, label = site['constant'], site['label']
            types = ','.join(map(str, site['user_parameter_type_ids']))
            data.append(f'''.const
ALIGN 8
boom_derived_sigpoly_types_{typ}_{cp} DWORD {types}
ALIGN 8
boom_derived_sigpoly_site_{typ}_{cp} DWORD 04953484Dh,1,64,{site['mode']}
 DWORD {site['user_argument_count']},{site['return_type_id']},{site['caller_type_id']},{cp}
 QWORD OFFSET boom_derived_sigpoly_types_{typ}_{cp}
 QWORD {epoch},{token},0
.code
PUBLIC {label}
{label} PROC FRAME
 .endprolog
 lea r8,boom_derived_sigpoly_site_{typ}_{cp}
 lea r9,boom_mhn_invoke_exact_pool
 jmp boom_mhn_invoke_exact_external
{label} ENDP
''')
    data.append('END\n')
    return ''.join(data)
