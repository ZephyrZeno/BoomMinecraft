"""Render source-bound support for captured, static-reference hidden Classes.

This pure renderer consumes a reserved namespace and compiler slot records. Each
record includes the actual emitter's ``bindings`` plus its method and call-site
models. Callers lock and verify those inputs before calling this API. No input
file, Java body, class identity, runtime registration or execution is created here.
"""
import re
import importlib.util
from pathlib import Path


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


def _dmh_descriptor(descriptor, *, terminal_member=False, allow_int_result=False):
    _require(isinstance(descriptor, str), "DMH method descriptor is absent")
    result = r"(?:Ljava/lang/Object;|V|I)" if allow_int_result else r"(?:Ljava/lang/Object;|V)"
    match = re.fullmatch(r"\(((?:Ljava/lang/Object;|I)*(?:Ljava/lang/invoke/MemberName;)?)\)" + result, descriptor)
    _require(match is not None, "DMH currently supports exact Object/I inputs and an Object or void result")
    parameters = re.findall(r"Ljava/lang/Object;|Ljava/lang/invoke/MemberName;|I", match[1])
    _require(''.join(parameters) == match[1] and parameters and len(parameters) <= 32,
             "Invalid DMH reference/I argument vector")
    _require((parameters[-1] == 'Ljava/lang/invoke/MemberName;') == terminal_member,
             "Static sigpoly requires one terminal MemberName; entry descriptors do not contain it")
    return [{'Ljava/lang/Object;': 4591, 'I': 109940, 'Ljava/lang/invoke/MemberName;': 4939}[p]
            for p in parameters]


def _mh_mixed_descriptor(descriptor, *, allow_zero_user=False):
    _require(isinstance(descriptor, str), "Mixed MH method descriptor is absent")
    match = re.fullmatch(r"\(((?:Ljava/lang/Object;|I)*)\)Ljava/lang/Object;", descriptor)
    _require(match is not None,
             "Mixed MH mode2 requires exact Object/I parameters and an Object result")
    parameters = re.findall(r"Ljava/lang/Object;|I", match[1])
    _require((parameters or allow_zero_user) and len(parameters) <= 31,
             "Mixed MH mode2 supports Object/I parameters, Object result and at most32 raw slots")
    return [4591 if parameter == 'Ljava/lang/Object;' else 109940 for parameter in parameters]


def _special_key(site):
    """Use the independent source key validator; never recanonicalize a key."""
    path = Path(__file__).with_name('method-handle-link-special-source.py')
    spec = importlib.util.spec_from_file_location('derived_hidden_special_key_source', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    model = site['key_model']
    raw = module.validate_model(model)
    return model, raw


def _validated_slots(namespace, compiler_slots, *, compilation_profile='lambdaform-mh'):
    _require(compilation_profile in ('lambdaform-mh', 'lambdaform-dmh-static', 'lambdaform-dmh-special', 'lambdaform-mh-delegate', 'lambdaform-mh-spread', 'lambdaform-mh-mixed', 'lambdaform-mh-static-entry'), "Unknown hidden support compilation profile")
    delegate = compilation_profile == 'lambdaform-mh-delegate'
    spread = compilation_profile == 'lambdaform-mh-spread'
    static_entry = compilation_profile == 'lambdaform-mh-static-entry'
    mixed = static_entry or compilation_profile == 'lambdaform-mh-mixed'
    special = compilation_profile == 'lambdaform-dmh-special'
    dmh = special or compilation_profile == 'lambdaform-dmh-static'
    _require(namespace.get('flags') == 10 and namespace.get('initialize') == 1 and
             namespace.get('lookup_type') == 4925,
             "Only the verified flags10, initialized LambdaForm ClassData domain is supported")
    if static_entry:
        _require(namespace.get('definition_profile') == compilation_profile,
                 "Static-entry support requires its explicit definition profile")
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
        if static_entry:
            _require(slot.get('definition_profile') == compilation_profile,
                     "Reserved static-entry profile differs")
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
        if static_entry:
            _require(all(isinstance(name, str) and name and
                         (name == '<clinit>' or not any(c in name for c in '.;[/<>\0'))
                         for name in named),
                     "Invalid original static-entry method name")
            entries = [name for name in named if not name.startswith('<')]
            _require(len(entries) == 1,
                     "Static-entry support requires one original non-special method")
            entry_name = entries[0]
        else:
            entry_name = 'delegate' if delegate else 'invokeSpecial' if special else 'invokeStatic' if dmh else 'invoke'
        _require(set(named) == {entry_name, '<clinit>'}, "Unknown method shape for explicit compilation profile")
        invoke, clinit = named[entry_name], named['<clinit>']
        if static_entry:
            _require(invoke['ordinal'] == 0 and clinit['ordinal'] == 1,
                     "Static-entry source requires entry ordinal0 and clinit ordinal1")
        if mixed:
            _mh_mixed_descriptor(invoke['descriptor'])
        elif dmh or delegate:
            _dmh_descriptor(invoke['descriptor'], allow_int_result=special)
        else:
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
        signature_kind = 'StaticSpecialSignaturePolymorphic' if special else 'StaticSignaturePolymorphic' if dmh else 'SignaturePolymorphic'
        _require(set(groups) <= {'ClassLiteral', 'OwnStaticField', 'NormalStatic',
                                'InstanceField', signature_kind} | ({'NormalVirtual'} if delegate else set()), "Unknown emitter binding domain for explicit profile")
        literals, statics, normals = [groups.get(key, []) for key in
                                      ('ClassLiteral', 'OwnStaticField', 'NormalStatic')]
        _require(len(literals) == len(statics) == 1 and (len(normals) == 2 if spread else len(normals) >= 1 if dmh else len(normals) == 1),
                 "Missing or extra ClassData bindings")
        _require(literals[0]['represented_type'] == typ and literals[0]['class_type'] == 4484 and
                 literals[0]['label'] == literal and statics[0]['field_id'] == fid and
                 statics[0]['declared_slot'] == 0, "Self-Class or static-field binding differs")
        class_data = [b for b in normals if b['holder'] == 4972 and b['method_uid'] == 47111]
        _require(len(class_data) == 1 and class_data[0]['declared_slot'] == 6 and class_data[0]['code_sha256'] ==
                 '9015695a7d82b178377f8be44cb559db4e130e8023cbea89e12d01d230b95689',
                 "The verified original MethodHandles.classData binding is required")
        for normal in normals:
            _sha(normal['code_sha256'])
            _integer(normal['method_uid'], 1, 0xffffffff, "Invalid original static method UID")
            _sha(normal['source_proof']['digest']['sha256'])
        if static_entry:
            arrays = compiled.get('retained_arrays', [])
            _require(isinstance(arrays, list) and len(arrays) <= 1,
                     "Static-entry support permits one retained Object array identity")
            for array in arrays:
                _require(array['descriptor'] == '[Ljava/lang/Object;' and
                         array['component_type_id'] == 4591,
                         "Static-entry retained array component differs")
                _integer(array['runtime_type_id'], 1, namespace['old_type_capacity'] - 1,
                         "Retained array must precede the new definition namespace")
                _sha(array['source_proof']['digest']['sha256'])
                _require(isinstance(array['metadata_pointer'], str) and
                         array['metadata_pointer'].startswith('/'),
                         "Retained array needs its exact source-row JSON pointer")
        if spread:
            arrays = compiled.get('retained_arrays', [])
            _require(len(arrays) == 1 and arrays[0]['descriptor'] == '[Ljava/lang/Object;' and
                     arrays[0]['component_type_id'] == 4591,
                     "Spread requires its original retained Object array identity")
            _integer(arrays[0]['runtime_type_id'], 1, namespace['old_type_capacity'] - 1,
                     "Retained array must precede the new definition namespace")
            _sha(arrays[0]['source_proof']['digest']['sha256'])
            _require(isinstance(arrays[0]['metadata_pointer'], str) and
                     arrays[0]['metadata_pointer'].startswith('/'),
                     "Retained array needs its exact source-row JSON pointer")
            checks = [b for b in normals if b['holder'] == 4944 and b['method_uid'] == 46816]
            calls = compiled.get('ordinary_static_calls', [])
            _require(len(checks) == len(calls) == 1 and checks[0]['declared_slot'] == 10,
                     "Spread needs the original checkSpreadArgument static entry")
            check, call = checks[0], calls[0]
            _require(call['method_name'] == 'checkSpreadArgument' and
                     call['invocation_descriptor'] == '(Ljava/lang/Object;I)V' and
                     call['source_opcode'] == 184 and
                     all(call[key] == check[key] for key in
                         ('constant', 'holder', 'declared_slot', 'method_uid', 'code_sha256')),
                     "Spread ordinary static source contract differs")
            pcs = invoke.get('original_PC_sequence', invoke.get('original_pcs', []))
            _require(call['occurrences'] and all(use['method_ordinal'] == invoke['ordinal'] and
                     use['opcode'] == 184 and use['PC'] in pcs for use in call['occurrences']),
                     "Ordinary spread check is not an original invoke PC")
        _require(all(b['storage_bytes'] == 8 for b in groups.get('InstanceField', [])),
                 "Primitive instance fields are outside this support domain")
        if delegate:
            virtuals = groups.get('NormalVirtual', [])
            calls = compiled.get('ordinary_virtual_calls', [])
            _require(len(virtuals) == len(calls) == 1, "Delegate needs its original ordinary virtual call")
            virtual, call = virtuals[0], calls[0]
            _require(call['source_opcode'] == 182 and call['invocation_descriptor'] == '()Ljava/lang/invoke/MethodHandle;' and
                     call['method_name'] == 'getTarget' and call['complete_ordinary_virtual_dispatch'] is True and
                     call['all_concrete_target_entry_and_body_sources_provided'] is True and
                     call['abstract_declaration_called_directly'] is False and
                     all(virtual[key] == call[key] for key in ('constant','holder','declared_slot','declaration_uid','label')),
                     "Delegate ordinary dispatch source contract differs")
            pcs = invoke.get('original_PC_sequence', invoke.get('original_pcs', []))
            _require(call['occurrences'] and all(use['method_ordinal'] == invoke['ordinal'] and
                     use['opcode'] == 182 and use['PC'] in pcs for use in call['occurrences']),
                     "Ordinary virtual use is not an original delegate PC")
        sites = compiled['call_sites']
        _require(isinstance(sites, list) and sites, "Explicit compiler call sites are required")
        polymorphic = {b['constant']: b for b in groups.get(signature_kind, [])}
        _require(len(sites) == len(polymorphic), "Compiler call-site coverage differs")
        seen_cp = set()
        for site in sites:
            cp = _integer(site['constant'], 1, 65535, "Invalid call-site CP index")
            _require(cp not in seen_cp and cp in polymorphic, "Duplicate or unbound call site")
            seen_cp.add(cp)
            binding = polymorphic[cp]
            if dmh:
                raw_types = _dmh_descriptor(site['invocation_descriptor'], terminal_member=True, allow_int_result=special)
                _require(len(raw_types) >= 2, "Zero-user-argument DMH sites are not in this support profile")
                if special:
                    key, raw_key = _special_key(site)
                    key_symbol = _symbol(site['key_symbol'])
                    _require(key_symbol != site['label'] and key_symbol not in seen_labels,
                             "Duplicate Special key symbol")
                    seen_labels.add(key_symbol)
                    _require(site['signature_kind'] == 3 and 'mode' not in site and
                             site['source_opcode'] == 184 and
                             key['label'] == site['label'] and key['constant'] == cp and
                             key['caller']['id'] == typ and key['type_capacity'] == namespace['type_capacity'] and
                             key['full_parameter_type_IDs'] == raw_types and
                             key['full_return_type_ID'] == site['return_type_id'] and
                             site['key_symbol'] == key['key_symbol'],
                             "Special key differs from compiler CP, signature or reserved identity")
                _require((special or site['mode'] == 3) and site['source_opcode'] == 184 and
                         site['raw_parameter_type_ids'] == raw_types and
                         site['raw_argument_count'] == len(raw_types) and
                         site['user_parameter_type_ids'] == raw_types[:-1] and
                         site['user_argument_count'] == len(raw_types) - 1 and
                         site['entry_point'] == ('boom_mhn_intrinsic_signature_invoke' if special else 'boom_mhn_link_static_external'),
                         "DMH mode3 must retain exact I/user arguments and its terminal MemberName")
            elif delegate or mixed:
                user_types = (_mh_mixed_descriptor(site['invocation_descriptor'], allow_zero_user=True) if mixed
                              else _dmh_descriptor(site['invocation_descriptor']))
                _require(site['mode'] == 2 and site['source_opcode'] == 182 and
                         site['user_parameter_type_ids'] == user_types and
                         site['user_argument_count'] == len(user_types) and
                         (not mixed or site['raw_parameter_type_ids'] == [4941, *user_types]) and
                         site['raw_argument_count'] == len(user_types) + 1 and
                         site['entry_point'] == 'boom_mhn_invoke_exact_external',
                         "Typed delegate mode2 must retain exact I and its MH receiver")
            else:
                argc = _reference_descriptor(site['invocation_descriptor'])
                _require(site['mode'] == 2 and site['user_argument_count'] == argc and
                         site['raw_argument_count'] == argc + 1 and
                         site['user_parameter_type_ids'] == [4591] * argc,
                         "Unsupported legacy mode or raw argument vector")
            expected_return = 109940 if special and site['invocation_descriptor'].endswith(')I') else 109944 if (dmh or delegate) and site['invocation_descriptor'].endswith(')V') else 4591
            _require(site['return_type_id'] == expected_return and site['caller_type_id'] == typ,
                     "Unsupported return or caller type")
            _require(binding['holder'] == 4941 and binding['declared_slot'] == (7 if special else 6 if dmh else 4) and
                     binding['declaration_uid'] == site['original_declaration_uid'] == (46749 if special else 46748 if dmh else 46746) and
                     binding['label'] == site['label'], "Original signature-polymorphic binding differs")
            label = _symbol(site['label'])
            _require(label not in seen_labels, "Duplicate compiler symbol")
            seen_labels.add(label)
            uses = site['occurrences']
            pcs = invoke.get('original_PC_sequence', invoke.get('original_pcs', []))
            _require(uses and all(use['method_ordinal'] == invoke['ordinal'] and
                     use['opcode'] == (184 if dmh else 182) and use['PC'] in pcs for use in uses),
                     "Call-site use is not an original invoke PC")
            _require(len({(u['method_ordinal'], u['PC']) for u in uses}) == len(uses),
                     "Duplicate original call-site occurrence")
        _require(seen_cp == polymorphic.keys(), "Missing original polymorphic call site")
        rows.append(dict(type_id=typ, source_sha=source_sha, invoke=invoke, clinit=clinit,
                         init_body=init_body, static=static, literal=literal, sites=sites,
                         site_service='boom_mhn_intrinsic_signature_invoke' if special else 'boom_mhn_link_static_external' if dmh else 'boom_mhn_invoke_exact_external'))
    _require(seen_types == compiled_by_type.keys(), "Unreserved compiler definition")
    return rows


def definition_assembly(namespace, compiler_slots, epoch, token, root_symbol, *, compilation_profile='lambdaform-mh'):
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
    slots = _validated_slots(namespace, compiler_slots, compilation_profile=compilation_profile)
    procs = {'boom_class_ensure32', 'boom_java_class_load'}
    procs.update(s['site_service'] for s in slots)
    procs.update(s['init_body'] for s in slots)
    symbols = {'boom_java_class_pool', 'boom_java_class_roots', 'boom_runtime_type_map',
               'boom_heap_ptr', 'boom_mhn_method_pool', 'boom_layout4484', 'boom_layout4680',
               'boom_layout4925', 'boom_t4925', 'boom_t4591', 'boom_class4591',
               'boom_mhn_invoke_exact_pool'}
    if compilation_profile == 'lambdaform-dmh-special':
        symbols.discard('boom_mhn_invoke_exact_pool')
    _require(root_symbol not in procs | symbols and all(root_symbol not in
             {s['static'], s['literal'], f'boom_hidden_failure{s["type_id"]}'} |
             {site['label'] for site in s['sites']} for s in slots), "Root symbol collides")
    if compilation_profile == 'lambdaform-dmh-special':
        _require(all(root_symbol != site['key_symbol'] for slot in slots for site in slot['sites']),
                 "Root symbol collides with a Special key")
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
            if compilation_profile == 'lambdaform-dmh-special':
                key, raw_key = _special_key(site)
                _require(key['source_epoch'] == epoch and key['namespace_token'] == token,
                         "Special key epoch or namespace differs from this support image")
                key_symbol = _symbol(site['key_symbol'])
                data.append('.const\nALIGN 8\nPUBLIC ' + key_symbol + '\n')
                data.append(_byte_lines(key_symbol, raw_key))
                data.append(f'.code\nPUBLIC {label}\n{label} PROC FRAME\n .endprolog\n lea r8,{key_symbol}\n jmp boom_mhn_intrinsic_signature_invoke\n{label} ENDP\n')
                continue
            types = ','.join(map(str, site['user_parameter_type_ids']))
            vector = f'boom_derived_sigpoly_types_{typ}_{cp}'
            vector_declaration = vector + ' DWORD ' + types + '\nALIGN 8\n' if types else ''
            vector_pointer = 'OFFSET ' + vector if types else '0'
            data.append(f'''.const
ALIGN 8
{vector_declaration}\
boom_derived_sigpoly_site_{typ}_{cp} DWORD 04953484Dh,1,64,{site['mode']}
 DWORD {site['user_argument_count']},{site['return_type_id']},{site['caller_type_id']},{cp}
 QWORD {vector_pointer}
 QWORD {epoch},{token},0
.code
PUBLIC {label}
{label} PROC FRAME
 .endprolog
 lea r8,boom_derived_sigpoly_site_{typ}_{cp}
 lea r9,boom_mhn_invoke_exact_pool
 jmp {slot['site_service']}
{label} ENDP
''')
    data.append('END\n')
    return ''.join(data)


def definition_assembly_dmh(namespace, compiler_slots, epoch, token, root_symbol):
    """Explicit DMH/static profile: original invokeStatic, exact I and mode3.

    It adds no Java body, implicit MethodHandle receiver or Code0 method entry.
    Existing callers of definition_assembly retain the reference-only MH profile.
    Namespace.profile continues to describe image lifetime, not this selection.
    """
    return definition_assembly(namespace, compiler_slots, epoch, token, root_symbol,
                               compilation_profile='lambdaform-dmh-static')


def definition_assembly_dmh_special(namespace, compiler_slots, epoch, token, root_symbol):
    """Explicit static linkToSpecial: real receiver in raw argv, full kind3 key.

    The source key API validates the exact canonical BSGN; the unchanged
    signature bridge and typed Special backend own lookup, roots and dispatch.
    """
    return definition_assembly(namespace, compiler_slots, epoch, token, root_symbol,
                               compilation_profile='lambdaform-dmh-special')


def definition_assembly_mh_delegate(namespace, compiler_slots, epoch, token, root_symbol):
    """Typed invokeBasic mode2 plus source-bound ordinary virtual getTarget.

    Existing complete dispatch and its abstract/error rows stay external. This
    renderer creates no target body, fixed implementation, or runtime kernel.
    """
    return definition_assembly(namespace, compiler_slots, epoch, token, root_symbol,
                               compilation_profile='lambdaform-mh-delegate')


def definition_assembly_mh_spread(namespace, compiler_slots, epoch, token, root_symbol):
    """Original spread check, retained Object[] and reference invokeBasic sites.

    The compiler emits the original array casts/loads through the existing typed
    array runtime. This renderer adds no array layout, Java body or native check.
    """
    return definition_assembly(namespace, compiler_slots, epoch, token, root_symbol,
                               compilation_profile='lambdaform-mh-spread')


def definition_assembly_mh_mixed(namespace, compiler_slots, epoch, token, root_symbol):
    """Generic Object/I-to-Object MH Code with exact typed invokeBasic mode2.

    The existing numeric backend emits original I32 operations. The original
    native declaration remains provenance and never becomes a fabricated body.
    Namespace lifetime/profile selection stays independent of this source seam.
    """
    return definition_assembly(namespace, compiler_slots, epoch, token, root_symbol,
                               compilation_profile='lambdaform-mh-mixed')


def definition_assembly_mh_static_entry(namespace, compiler_slots, epoch, token, root_symbol):
    """One source-declared LF static entry, exact Object/I and Basic mode2.

    The entry name and ordinal come from matching compiler/namespace declarations.
    The existing bytecode emitter owns reference-array checks, writes and roots;
    this renderer emits no Java body or replacement array implementation.
    """
    return definition_assembly(namespace, compiler_slots, epoch, token, root_symbol,
                               compilation_profile='lambdaform-mh-static-entry')


def definition_assembly_injected_invoker(namespace, compiler_slots, epoch, token, root_symbol):
    """Two original invokeExact entries and independent NULL-initializer data.

    The actual definition name/domain is source-bound separately from the raw
    Classfile name. This profile has no fields, clinit, failure/static root bank
    or ClassData factory. The native definition transaction supplies ClassData.
    """
    epoch = _integer(epoch, 1, 0xffffffffffffffff, "Invalid source epoch")
    token = _integer(token, 1, 0xffffffffffffffff, "Invalid namespace token")
    _symbol(root_symbol)  # Compatible call interface; this domain has zero cells.
    _require(namespace.get('definition_profile') == 'caller-sensitive-injected-invoker' and
             namespace.get('flags') == 3 and namespace.get('initialize') == 1 and
             namespace.get('raw_class_name') == 'InjectedInvoker',
             "An explicit initialized, named InjectedInvoker namespace is required")
    _require(isinstance(compiler_slots, dict) and compiler_slots.get('profile') == namespace['definition_profile'] and
             compiler_slots.get('definition_flags') == 3 and compiler_slots.get('initialize') == 1 and
             compiler_slots.get('class_data_type_id') == 4484 and
             compiler_slots.get('lookup_type_id') == namespace['lookup_type'] and
             compiler_slots.get('definition_source') == namespace['definition_source'],
             "Compiler and namespace definition policies differ")
    _sha(namespace['definition_source']['digest']['sha256'])
    domain = compiler_slots['definition_domain']
    _require(domain['loader_index'] == 2 and domain['module_index'] == 44 and
             domain['lookup_type_id'] == namespace['lookup_type'] and
             domain['effective_nest_host_id'] == namespace['lookup_type'] and
             domain['class_data_source'] == 'canonical_lookup_Class' and
             domain['protection_domain_source'] == 'existing_bound_lookup_domain',
             "The source-bound application lookup/ClassData/PD domain differs")
    expected_methods = {
        'invoke_V': ('(Ljava/lang/invoke/MethodHandle;[Ljava/lang/Object;)Ljava/lang/Object;', [58257]),
        'reflect_invoke_V': ('(Ljava/lang/invoke/MethodHandle;Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;', [4591, 58257]),
    }
    compiled = compiler_slots['slots']
    _require(len(compiled) == len(namespace['slots']) and compiled,
             "Explicit compiled InjectedInvoker definitions are required")
    by_type = {c['definition']['runtime_type_id']: c for c in compiled}
    _require(len(by_type) == len(compiled), "Duplicate compiled definition")
    data = ['option casemap:none\nEXTERN boom_t4591:BYTE\n',
            'EXTERN boom_mhn_invoke_exact_pool:BYTE\nEXTERN boom_mhn_invoke_exact_external:PROC\n']
    seen_methods, seen_symbols = set(), set()
    for slot in namespace['slots']:
        typ = _integer(slot['type_id'], 1, 0xffffffff, "Invalid reserved type")
        current = by_type[typ]
        definition = current['definition']
        mirror = slot['class_mirror']
        _require(slot['class_id'] == typ and all(mirror.get(k) == v for k, v in dict(
            type_id=typ, superclass=4591, component=None, flags=2, loader=2, module=44, raw_access=34, major=65).items()),
            "InjectedInvoker Class loader/module/hierarchy source differs")
        _require(slot['layout'] == dict(abi=2, payload_bytes=0, reference_prefix=0, fields=[]) and
                 slot.get('fields') == [] and 'static_field' not in slot and slot.get('initializer') is None and
                 current.get('initializer_body') is None and definition['fields'] == [] and
                 'static_symbol' not in current and 'class_literal_symbol' not in current,
                 "NoWork definitions must not introduce fields, clinit or static roots")
        _require(definition['loader'] == domain['loader'] and definition['loader_generation'] == domain['loader_generation'] and
                 definition['class_data_present'] is True,
                 "Compiled loader generation or ClassData policy differs")
        name = current['definition_name']
        _require(name['raw_class_name'] == slot['raw_class_name'] == namespace['raw_class_name'] and
                 name['requested_binary_name'] == slot['defined_name'] == namespace['defined_name'],
                 "Raw and requested definition names differ from their source")
        _sha(name['source_proof']['digest']['sha256'])
        arrays = current['retained_arrays']
        _require(len(arrays) == 1 and arrays[0]['descriptor'] == '[Ljava/lang/Object;' and
                 arrays[0]['runtime_type_id'] == 58257 and arrays[0]['component_type_id'] == 4591 and
                 arrays[0].get('loader_resolution') is not None,
                 "invokeExact needs the explicitly delegated original Object[] identity")
        _sha(arrays[0]['source_proof']['digest']['sha256'])
        _sha(arrays[0]['loader_resolution']['digest']['sha256'])
        methods, declarations = current['methods'], slot['methods']
        _require(len(methods) == len(declarations) == 2 and
                 definition['methods'] == [m['id'] for m in sorted(declarations, key=lambda m: m['ordinal'])],
                 "Two independent ordinary method reservations are required")
        declared = {m['ordinal']: m for m in declarations}
        named = {}
        for method in methods:
            source = declared[method['ordinal']]
            uid = _integer(method['method_uid'], 1, 0xffffffff, "Invalid ordinary method UID")
            _require(uid not in seen_methods and uid == source['id'] and source['class_id'] == typ and
                     all(method[k] == source[k] for k in ('name', 'descriptor', 'access', 'code_length')) and
                     method['access'] == 8 and not method['clinit_uses_body_entry'] and
                     _method_sha(method) == _sha(source['code_sha256']),
                     "Original ordinary method/Code differs")
            seen_methods.add(uid)
            _require(method['name'] not in named and method['name'] in expected_methods and
                     method['descriptor'] == expected_methods[method['name']][0],
                     "Unknown InjectedInvoker entry signature")
            named[method['name']] = method
        _require(set(named) == set(expected_methods), "Missing original InjectedInvoker entry")
        bindings = {b['constant']: b for b in current['bindings']}
        sites = current['call_sites']
        _require(len(bindings) == len(current['bindings']) == len(sites) == 2 and
                 all(b['kind'] == 'ExactSignaturePolymorphic' for b in bindings.values()),
                 "Only the two original invokeExact bindings belong to this domain")
        source_sha = _sha(slot['source_sha256'])
        _require(source_sha == namespace['class_file']['digest']['sha256'], "Classfile source differs")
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
 QWORD 0
 DWORD {typ},0
 QWORD 0,0,0,0
.const
ALIGN 8
boom_hidden_source_binding{typ} DWORD 0544D4448h,1,{typ},2
''')
        data.append(_byte_lines(f'boom_hidden_Class_SHA{typ}', bytes.fromhex(source_sha)))
        for method in sorted(methods, key=lambda m: m['ordinal']):
            data.append(_byte_lines(f'boom_hidden_method_Code_SHA{method["method_uid"]}', bytes.fromhex(_method_sha(method))))
        covered_methods, covered_constants = set(), set()
        for site in sites:
            cp = _integer(site['constant'], 1, 65535, "Invalid invokeExact CP")
            _require(cp not in covered_constants and cp in bindings, "Duplicate or unbound invokeExact CP")
            covered_constants.add(cp)
            binding = bindings[cp]
            uses = site['occurrences']
            _require(uses and len({u['method_ordinal'] for u in uses}) == 1, "Ambiguous invokeExact method use")
            ordinal = uses[0]['method_ordinal']
            method, = [m for m in methods if m['ordinal'] == ordinal]
            _require(ordinal not in covered_methods, "Missing independent invokeExact entry use")
            covered_methods.add(ordinal)
            users = expected_methods[method['name']][1]
            invocation_descriptor = method['descriptor'].replace('Ljava/lang/invoke/MethodHandle;', '', 1)
            _require(site['mode'] == 1 and site['source_opcode'] == 182 and
                     site['invocation_descriptor'] == invocation_descriptor and site['user_parameter_type_ids'] == users and
                     site['user_argument_count'] == len(users) and site['raw_argument_count'] == len(users) + 1 and
                     site['raw_parameter_type_ids'] == [4941, *users] and site['return_type_id'] == 4591 and
                     site['caller_type_id'] == typ and site['entry_point'] == 'boom_mhn_invoke_exact_external' and
                     binding['holder'] == 4941 and binding['declared_slot'] == 2 and
                     binding['declaration_uid'] == site['original_declaration_uid'] and binding['label'] == site['label'],
                     "invokeExact mode, full array descriptor or receiver differs")
            pcs = method.get('original_PC_sequence', method.get('original_pcs', []))
            _require(all(u['opcode'] == 182 and u['PC'] in pcs for u in uses), "invokeExact is not an original Code PC")
            label = _symbol(site['label'])
            _require(label not in seen_symbols and label != root_symbol, "Duplicate source symbol")
            seen_symbols.add(label)
            vector = ','.join(map(str, users))
            data.append(f'''.const
ALIGN 8
boom_derived_sigpoly_types_{typ}_{cp} DWORD {vector}
ALIGN 8
boom_derived_sigpoly_site_{typ}_{cp} DWORD 04953484Dh,1,64,1
 DWORD {len(users)},4591,{typ},{cp}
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
        _require(len(covered_methods) == 2, "Missing original method call-site coverage")
    data.append('END\n')
    return ''.join(data)


def definition_assembly_captured_reference_lambda(namespace, compiler_slots, epoch, token, root_symbol,
                                                 *, field_metadata_views=()):
    """Source-bound captured instance fields, real ctor/run and NULL initializer.

    This explicit application-loader domain does not emit method bodies, a
    capture factory, field-map callbacks, static cells or caller substitutions.
    Existing numeric emission owns constructor verification and field accesses;
    metadata owns ordinary constructor lookup and the interface dispatch row.
    """
    epoch = _integer(epoch, 1, 0xffffffffffffffff, "Invalid source epoch")
    token = _integer(token, 1, 0xffffffffffffffff, "Invalid namespace token")
    _symbol(root_symbol)  # Shared API only; this NoWork domain has no root bank.
    profile = 'caller-captured-reference-lambda'
    _require(namespace.get('definition_profile') == profile and namespace.get('flags') == 7 and
             namespace.get('initialize') == 1 and type(namespace.get('lookup_type')) is int and
             0 < namespace['lookup_type'] < namespace.get('old_type_capacity', 0),
             "An explicit captured-reference Lambda definition domain is required")
    _require(isinstance(compiler_slots, dict) and compiler_slots.get('profile') == profile and
             compiler_slots.get('definition_flags') == 7 and compiler_slots.get('initialize') == 1 and
             compiler_slots.get('lookup_type_id') == namespace['lookup_type'] and
             compiler_slots.get('class_data_type_id') is None and
             compiler_slots.get('definition_source') == namespace['definition_source'],
             "Compiled and reserved captured-Lambda definition policies differ")
    _sha(namespace['definition_source']['digest']['sha256'])
    domain = compiler_slots['definition_domain']
    _require(domain['loader_index'] == 2 and domain['module_index'] == 44 and
             domain['lookup_type_id'] == domain['effective_nest_host_id'] == namespace['lookup_type'] and
             domain['class_data_source'] == 'null' and
             domain['protection_domain_source'] == 'existing_bound_lookup_domain' and
             domain['java_caller_identity'] == 'fresh_definition_Class',
             "Captured-Lambda loader, NULL ClassData or caller identity differs")
    shape = compiler_slots['source_class']
    _require(shape['raw_name'] == namespace['raw_class_name'] == namespace['defined_name'] and
             shape['access'] == 0x1030 and shape['superclass'] == 'java/lang/Object' and
             shape['interfaces'] == ['java/security/PrivilegedAction'] and
             shape['class_attributes'] == [] and len(shape['fields']) == 2 and
             [(f['name'], f['descriptor'], f['access']) for f in shape['fields']] == [
                 ('arg$1', 'Ljava/lang/Class;', 18), ('arg$2', 'Ljava/lang/ClassLoader;', 18)],
             "Captured original class, interface or reference fields differ")
    compiled = compiler_slots['slots']
    _require(isinstance(compiled, list) and compiled and len(compiled) == len(namespace['slots']),
             "Explicit compiled instance Lambda definitions are required")
    by_type = {c['definition']['runtime_type_id']: c for c in compiled}
    _require(len(by_type) == len(compiled), "Duplicate compiled definition")
    data = ['option casemap:none\nEXTERN boom_t4591:BYTE\nEXTERN boom_t5850:BYTE\n']
    seen_types, seen_methods, seen_fields = set(), set(), set()
    for slot_index, slot in enumerate(namespace['slots']):
        typ = _integer(slot['type_id'], 1, 0xffffffff, "Invalid reserved type")
        _require(typ not in seen_types and slot['class_id'] == typ and slot.get('definition_profile') == profile,
                 "Captured-Lambda slot identity/profile differs")
        seen_types.add(typ)
        current = by_type[typ]
        definition = current['definition']
        mirror = slot['class_mirror']
        _require(all(mirror.get(k) == v for k, v in dict(type_id=typ, superclass=4591,
            component=None, flags=2, loader=2, module=44, raw_access=0x1030, major=65).items()) and
             slot['type'] == dict(kind=1, parent_component=4591, ancestors=[4591, 5850]) and
             slot['lookup_type'] == slot['effective_nest_host'] == slot['access_domain_alias'] == namespace['lookup_type'],
             "Captured-Lambda hierarchy, mirror or access alias differs")
        _require(slot['raw_class_name'] == namespace['raw_class_name'] and
                 slot['defined_name'] == namespace['defined_name'] and
                 slot['definition_source'] == namespace['definition_source'],
                 "Captured-Lambda slot name/source differs")
        _require(definition['loader'] == domain['loader'] and definition['loader_generation'] == domain['loader_generation'] and
                 definition['class_data_present'] is False and slot.get('initializer') is None and
                 current.get('initializer_body') is None and 'static_field' not in slot and
                 'static_symbol' not in current and 'class_literal_symbol' not in current and
                 current.get('call_sites', []) == [] and current.get('retained_arrays', []) == [],
                 "Instance NoWork definitions must not add static/ClassData/bytecode providers")
        fields = slot['fields']
        _require(len(fields) == 2 and definition['fields'] == [f['id'] for f in fields] and
                 slot['layout'] == dict(abi=2, payload_bytes=16, reference_prefix=2, fields=fields),
                 "Captured fields and complete reference layout differ")
        for ordinal, (field, source) in enumerate(zip(fields, shape['fields'])):
            fid = _integer(field['id'], 1, 0xffffffff, "Invalid instance field ID")
            _require(fid not in seen_fields and field['class_id'] == typ and field['index'] == ordinal and
                     all(field[k] == source[k] for k in ('name', 'descriptor', 'access')) and
                     field['offset'] == ordinal * 8 and field['width'] == field['storage_bytes'] == 8 and
                     field['reference'] is True,
                     "Captured field source, reservation, width or GC prefix differs")
            seen_fields.add(fid)
        declarations, methods = slot['methods'], current['methods']
        _require(len(declarations) == len(methods) == 2 and
                 definition['methods'] == [m['id'] for m in sorted(declarations, key=lambda m: m['ordinal'])],
                 "Real constructor/run reservations differ")
        declared = {m['ordinal']: m for m in declarations}
        _require(set(declared) == {0, 1}, "Constructor/run original ordinal changed")
        expected = [(0, '<init>', '(Ljava/lang/Class;Ljava/lang/ClassLoader;)V', 2, 5),
                    (1, 'run', '()Ljava/lang/Object;', 1, 4)]
        for ordinal, name, descriptor, access, frame in expected:
            source = declared[ordinal]
            method, = [m for m in methods if m['ordinal'] == ordinal]
            uid = _integer(method['method_uid'], 1, 0xffffffff, "Invalid instance method UID")
            _require(uid not in seen_methods and uid == source['id'] and source['class_id'] == typ and
                     all(method[k] == source[k] for k in ('name', 'descriptor', 'access', 'code_length')) and
                     (method['name'], method['descriptor'], method['access']) == (name, descriptor, access) and
                     source['frame_flags'] == frame and not method['clinit_uses_body_entry'] and
                     _method_sha(method) == _sha(source['code_sha256']),
                     "Original instance Code, flags or Java caller frame differs")
            seen_methods.add(uid)
        bindings = current['bindings']
        by_cp = {b['constant']: b for b in bindings}
        _require(len(by_cp) == len(bindings) == 4, "Captured original CP binding coverage differs")
        own = [b for b in bindings if b['kind'] == 'OwnInstanceField']
        _require(len(own) == 2 and {b['declared_slot'] for b in own} == {0, 1},
                 "Own instance fields must not be relabeled as original Class fields")
        for binding in own:
            field = fields[binding['declared_slot']]
            _require(binding['field_id'] == field['id'] and binding['offset'] == field['offset'] and
                     binding['storage_bytes'] == 8 and
                     binding['metadata_pointer'] == '/slots/' + str(slot_index),
                     "Compiled field binding differs from the reserved instance layout")
            if binding['metadata'] != compiler_slots['namespace']:
                # Models are supplied explicitly so this renderer remains pure.
                # The caller locks their Artifact bytes before invoking the API.
                views = [view['document'] for view in field_metadata_views
                         if view['artifact'] == binding['metadata']]
                _require(len(views) == 1, "One explicitly locked instance-field metadata view required")
                view = views[0]
                _require(view.get('schema') == 'source_bound_captured_field_metadata_view_v1' and
                         view.get('namespace') == compiler_slots['namespace'] and
                         view.get('slots') == namespace['slots'] and
                         view.get('original_captured_Class') == namespace['class_file'] and
                         view.get('only_new_slots') is True and view.get('Source_only') is True and
                         view.get('all_slot_fields_and_layouts_exact') is True and
                         view.get('identity_allocation_or_runtime_admission') is False,
                         "Bounded field view must preserve every exact reserved slot and original Class")
            _sha(binding['metadata']['digest']['sha256'])
        constructors = [b for b in bindings if b['kind'] == 'NormalConstructor']
        statics = [b for b in bindings if b['kind'] == 'NormalStatic']
        _require(len(constructors) == len(statics) == 1 and
                 (constructors[0]['holder'], constructors[0]['declared_slot'], constructors[0]['method_uid']) == (4591, 0, 42386) and
                 (statics[0]['holder'], statics[0]['declared_slot'], statics[0]['method_uid']) == (6612, 15, 66198),
                 "Original Object constructor and CallerSensitive ServiceLoader entry are required")
        for binding in constructors + statics:
            _sha(binding['code_sha256'])
            _sha(binding['source_proof']['digest']['sha256'])
        calls = current['normal_calls']
        _require(len(calls) == 2, "Missing original constructor/static invocation source")
        for binding, ordinal, opcode, pc, name, descriptor in [
                (constructors[0], 0, 183, 1, '<init>', '()V'),
                (statics[0], 1, 184, 8, 'load', '(Ljava/lang/Class;Ljava/lang/ClassLoader;)Ljava/util/ServiceLoader;')]:
            call, = [c for c in calls if c['constant'] == binding['constant']]
            method, = [m for m in methods if m['ordinal'] == ordinal]
            pcs = method.get('original_PC_sequence', method.get('original_pcs', []))
            _require(call['method_ordinal'] == ordinal and call['opcode'] == opcode and call['pc'] == pc and pc in pcs and
                     call['holder'] == binding['holder'] and call['declared_slot'] == binding['declared_slot'] and
                     call['method_uid'] == binding['method_uid'] and call['name'] == name and call['descriptor'] == descriptor and
                     call['entry_symbol'] == 'boom_m' + str(binding['method_uid']) and
                     call['source_proof'] == binding['source_proof'] and call['code_sha256'] == binding['code_sha256'],
                     "Normal call does not match its original CP/Code/source entry")
        _require(current['caller_identity'] == dict(run_frame_flags=4, constructor_frame_flags=5,
                 ServiceLoader_frame_flags=8, Java_caller='fresh_definition_Class',
                 access_alias=namespace['lookup_type'], rewrite_to_host=False, add_Hidden=False, add_ForceInline=False),
                 "Java caller identity must remain separate from access/nest aliases")
        source_sha = _sha(slot['source_sha256'])
        _require(source_sha == namespace['class_file']['digest']['sha256'], "Classfile source differs")
        data.append(f'''.const
ALIGN 8
PUBLIC boom_layout{typ}
boom_layout{typ} DWORD 04F424A43h,2
 QWORD 16
 DWORD 2,2
ALIGN 8
PUBLIC boom_t{typ}
boom_t{typ} DWORD 054595045h,1,1,0
 QWORD OFFSET boom_t4591,OFFSET boom_derived_ancestors{typ}
 DWORD 2,0
boom_derived_ancestors{typ} QWORD OFFSET boom_t4591,OFFSET boom_t5850
.data
ALIGN 8
PUBLIC boom_class{typ}
boom_class{typ} DWORD 0434C4153h,2,0,0
 QWORD 0
 DWORD {typ},0
 QWORD 0,0,0,0
.const
ALIGN 8
boom_hidden_source_binding{typ} DWORD 0544D4448h,1,{typ},2
''')
        data.append(_byte_lines(f'boom_hidden_Class_SHA{typ}', bytes.fromhex(source_sha)))
        for method in sorted(methods, key=lambda m: m['ordinal']):
            data.append(_byte_lines(f'boom_hidden_method_Code_SHA{method["method_uid"]}', bytes.fromhex(_method_sha(method))))
    data.append('END\n')
    return ''.join(data)
