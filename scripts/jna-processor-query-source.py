"""Qualify Kernel32 processor queries through an existing Native.invokeInt binding."""
from hashlib import sha256
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location('processor_int', Path(__file__).with_name('jna-invoke-int-source.py'))
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
require = F.require
API = 'GetLogicalProcessorInformationEx'
SIGNATURE = '(ILcom/sun/jna/Pointer;Lcom/sun/jna/platform/win32/WinDef$DWORDByReference;)Z'
HELPER = F.KERNEL32 + 'Util'
METHOD = 'getLogicalProcessorInformationEx'
DESCRIPTOR = '(I)[Lcom/sun/jna/platform/win32/WinNT$SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX;'
RELATION_ALL = 0xffff
INSUFFICIENT_BUFFER = 122


def memory_layout(memory, pointer, layout):
    """Bind the actual Memory class. Its inherited peer has an owner-relative offset."""
    cid = memory['id']
    data = layout['candidate']
    require(memory['name'] == F.MEMORY and pointer['name'] == F.POINTER
            and all(c['origin']['loader'] == 'vanilla-application'
                    and c['origin']['source_id'] == F.J.JAR for c in (memory, pointer))
            and layout['class_id'] == data['class'] == cid and not layout['diagnostic']
            and layout['name'] == F.MEMORY and layout['defining_loader'] == 'vanilla-application'
            and layout['source_sha256'] == memory['origin']['sha256']
            and data['payload_bytes'] == 24 and data['reference_prefix'] == 1
            and len(data['fields']) == 3, 'Wrong processor Memory layout')
    for owner, name, offset in [(pointer['id'], 'peer', 8), (cid, 'size', 16)]:
        fields = [f for f in data['fields'] if f['member']['owner'] == owner and f['member']['name'] == name]
        require(len(fields) == 1 and fields[0]['member']['descriptor'] == 'J'
                and not fields[0]['member']['access'] & 8 and fields[0]['reference'] is False
                and fields[0]['offset'] == offset and fields[0]['storage_bytes'] == 8,
                'Wrong native address or length field')
    return dict(class_id=cid, class_sha256=layout['source_sha256'], address=8, size=16)


def first_query(requests, prior, memory_id):
    """Bind the first size request to an independent sequence of native request counters."""
    require([r['request_index'] for r in requests] == [1, 2, 3, 4], 'Missing or repeated request index')
    layout, caller = prior['layout'], prior['callers'][0]
    uid = prior['entries'][0]['method']
    for request in requests[:3]:
        F.check_request(request, uid, caller['UID'], layout)
    query = requests[-1]
    require(all(r['caller_PC'] == caller['PC'] and r['current_metadata'] == query['current_metadata']
                for r in requests), 'Different Java call site or runtime type map')
    require(query['original_method'] == uid and query['caller_UID'] == caller['UID']
            and query['caller_return_in_original_frame'] and query['library'] == 'kernel32'
            and query['function_name'] == API and query['passed_flags'] == query['stored_flags'] == 63
            and query['peer_matches'] and query['library_handle_present']
            and query['argument_array'] == layout['args'] and query['argument_count'] == 3
            and memory_id not in layout['classes'].values()
            and query['argument_types'] == [layout['classes']['INTEGER'], memory_id, memory_id]
            and query['different_Memory'] and query['pointers_retained'] is False
            and query['relation'] == RELATION_ALL and query['buffer_bytes'] == 1
            and query['length_cell_bytes'] == 4, 'Unexpected Kernel32 processor query arguments')
    return query


def retry_path(code, query_pc, error_pc):
    """Require a failed call followed by a last-error check and a backwards retry on 122."""
    ops = {op['pc']: op for op in F.J.I.stream(code)}

    def step(pc, opcode):
        require(pc in ops and ops[pc]['opcode'] == opcode, 'Unexpected processor retry instruction')
        return ops[pc]['next']

    branch = step(query_pc, 185)
    test = step(branch, 154)  # ifne skips the error path
    receiver = query_pc - 6
    arguments = step(receiver, 178)
    require(step(step(step(arguments, 26), 44), 43) == query_pc and step(test, 178) == error_pc
            and ops[test]['operand'] == ops[receiver]['operand'], 'Wrong last-error receiver')
    save = step(error_pc, 185)
    load = step(save, 62)
    constant = step(load, 29)
    check = step(constant, 16)
    step(check, 159)
    retry = ops[check]['operand']['Branch']
    success = step(retry, 167)
    start = ops[retry]['operand']['Branch']
    require(ops[constant]['operand']['Immediate'] == INSUFFICIENT_BUFFER
            and start in ops and start < query_pc and ops[start]['opcode'] == 187
            and success == ops[branch]['operand']['Branch'] and success in ops,
            'Missing size retry or successful exit')
    return dict(query=query_pc, get_last_error=error_pc, error=INSUFFICIENT_BUFFER,
                retry=start, success=success)


def qualify(summary, sources, selection, prior, reference, layouts, requests):
    """Match the observed call to the selected JNA native, helper Code and both interfaces."""
    row = F.validate(prior)
    key = str(row['method'])
    require(selection['selected_runtime_provider_natives'][key] ==
            dict(row, family='jna_invoke_int', qualified_Source=reference)
            and key not in selection['selected_methods'], 'Different Native.invokeInt binding')
    states = {x['class_id']: x['source_sha256'] for x in selection['selected_classes']}
    inputs = {}

    def original(name, digest):
        cls = sources.lookup('vanilla-application', name)
        require(cls and cls['name'] == name and not cls['origin'].get('generated'), 'Original JNA class required')
        blob, refs = F.J.A.original_class(summary, cls)
        require(len(refs) == 1 and refs[0]['digest']['sha256'] == digest
                and sha256(blob).hexdigest() == cls['origin']['sha256'] == states[cls['id']],
                'Different original JNA class')
        inputs[refs[0]['path']] = refs[0]
        return cls, F.J.I.Source(blob)

    memory, _ = original(F.MEMORY, F.J.JAR_SHA)
    pointer, _ = original(F.POINTER, F.J.JAR_SHA)
    layout = memory_layout(memory, pointer, layouts[str(memory['id'])])
    query = first_query(requests, prior, memory['id'])
    helper, reader = original(HELPER, F.S.L.PLATFORM)
    kernel, api = original(F.KERNEL32, F.S.L.PLATFORM)
    uid, method = F.S.L.M._unique(helper, reader, METHOD, DESCRIPTOR)
    code = reader.code(method)
    binding = dict(class_id=helper['id'], name=METHOD, descriptor=DESCRIPTOR,
                   source_sha256=helper['origin']['sha256'], code_sha256=sha256(code['bytes']).hexdigest())
    require(method['access'] & 8 and selection['selected_methods'][str(uid)] == binding
            and not selection['dispatch_rows_pruned'], 'Processor helper selection differs')
    calls = []
    for name, descriptor in ((API, SIGNATURE), ('GetLastError', '()I')):
        target, declaration = F.S.L.M._unique(kernel, api, name, descriptor)
        require(declaration['access'] == 1025 and api.code(declaration) is None, 'Expected Kernel32 interface')
        member = dict(owner=F.KERNEL32, name=name, descriptor=descriptor, interface=True)
        sites = F.call_sites(reader, code, 185, member)
        require(len(sites) == 1, 'Ambiguous processor helper call')
        call = sites[0]
        label = f"boom_batch_call_{helper['id']}_{call['constant']}_185"
        site = selection['selected_dispatch_sites'][label]
        table = selection['selected_dispatch_tables'][str(site['table'])]
        require(uid in site['caller_methods'] and site['resolved_method'] == table['resolved_method'] == target
                and site['descriptor'] == descriptor and site['dispatch']['interface'] and table['interface']
                and not site['diagnostic'] and not table['diagnostic'], 'Wrong Kernel32 dispatch')
        calls.append(dict(call, label=label, table=site['table'], target=target))
    retry = retry_path(code['bytes'], calls[0]['PC'], calls[1]['PC'])
    return dict(verified=True, native=row, prior=reference, request=query, memory=layout,
                helper=dict(binding, UID=uid), calls=calls, retry=retry, inputs=list(inputs.values()),
                original_native_binding_retained=True, native_executed=False, full_game_ready=False)
