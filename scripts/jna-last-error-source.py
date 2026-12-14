"""Bind the original JNA NativeLibrary error override to the processor query's TLS slot."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct

spec = importlib.util.spec_from_file_location('processor_runtime', Path(__file__).with_name('jna-processor-query-runtime.py'))
K = importlib.util.module_from_spec(spec)
spec.loader.exec_module(K)
F, J, require = K.F, K.F.J, K.require
KERNEL = K.KERNEL.with_name('jna_last_error.asm.inc')
SERVICE = 'boom_jna_last_error_service'
REPORT_FILE = K.REPORT_FILE
OVERRIDE = F.NATIVE_LIBRARY + '$2'
DESCRIPTORS = ('([Ljava/lang/Object;Ljava/lang/Class;ZI)Ljava/lang/Object;',
               '(Ljava/lang/reflect/Method;[Ljava/lang/Class;Ljava/lang/Class;[Ljava/lang/Object;Ljava/util/Map;)Ljava/lang/Object;')
MEMBER = dict(owner=J.OWNER, name='getLastError', descriptor='()I', interface=False)
BOX = dict(owner='java/lang/Integer', name='valueOf', descriptor='(I)Ljava/lang/Integer;', interface=False)


def qualify(summary, sources, selection, trace, prior, stop, frontier, observations):
    """The shared diagnostic's first recorded caller need not be the Windows caller."""
    F.validate(prior)
    states = {r['class_id']: r['source_sha256'] for r in selection['selected_classes']}

    def original(name):
        cls = sources.lookup('vanilla-application', name)
        require(cls and cls['origin']['source_id'] == J.JAR and cls['name'] == name
                and cls['origin']['loader'] == 'vanilla-application', 'Expected original JNA class')
        blob, refs = J.A.original_class(summary, cls)
        require(len(refs) == 1 and refs[0]['digest']['sha256'] == J.JAR_SHA
                and sha256(blob).hexdigest() == cls['origin']['sha256'] == states[cls['id']], 'Different JNA class')
        return cls, J.I.Source(blob), refs[0]

    native, reader, jar = original(J.OWNER)
    uid, method = F.S.L.M._unique(native, reader, MEMBER['name'], MEMBER['descriptor'])
    cid, symbol = native['id'], f'boom_m{uid}'
    require(prior['entries'][0]['class_id'] == cid and method['access'] == 265 and reader.code(method) is None
            and str(uid) not in selection['selected_methods'] and str(uid) not in selection['selected_runtime_provider_natives']
            and selection['unprovided_diagnostic_symbols'].count(symbol) == 1, 'Expected unbound public static native')
    require(trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n'
                        f' DWORD 0,{cid}\n QWORD 0\n') == 1, 'Different native trace')
    diag, edge = stop['diagnostic'], frontier['binding']
    require(stop['verified'] and not stop['next_is_original_Java_Code_gap'] and diag['canonical_symbol'] == symbol
            and stop['target']['UID'] == uid and stop['target']['origin'] == native['origin']
            and frontier['symbol'] == edge['label'] == symbol and frontier['class_id'] == cid
            and frontier['kind'] == 'method' and frontier['source_sha256'] == native['origin']['sha256']
            and edge['kind'] == 'native_declaration' and edge['resolved_method'] == uid
            and edge['opcode'] == 184 and edge['descriptor'] == '()I' and not edge['implemented']
            and diag['DWORDs'] == [diag['row'], 2, cid, uid, edge['constant'], 184], 'Different shared native diagnostic')
    helper, raw, same = original(OVERRIDE)
    require(same == jar, 'Different override source')
    callers = []
    for descriptor in DESCRIPTORS:
        mid, override = F.S.L.M._unique(helper, raw, 'invoke', descriptor)
        code = raw.code(override)
        candidate = selection['selected_methods'][str(mid)]
        require(not override['access'] & 8 and code['bytes'] == bytes.fromhex('b80003b80004b0')
                and raw.member(3) == MEMBER and raw.member(4) == BOX
                and candidate == dict(class_id=helper['id'], name='invoke', descriptor=descriptor,
                                      source_sha256=helper['origin']['sha256'], code_sha256=sha256(code['bytes']).hexdigest()),
                'Unverified JNA last error override')
        callers.append(dict(candidate, UID=mid, PC=0, opcode=184, constant=3, member=MEMBER))
    require(len(observations) >= 2 and len({o['execution']['path'] for o in observations}) == len(observations),
            'Independent execution receipts required')
    for obs in observations:
        pq = obs['processor_query']
        require(obs['verified'] and obs['actual_build'] == stop['actual_build'] and obs['actual_PE'] == stop['actual_PE']
                and obs['Main_stages'] == [1, 1, 0] and obs['first_diagnostic_row'] == diag['row']
                and obs['natural_termination'] and obs['cleanup_verified'] and not obs['timed_out']
                and pq['requests'] == pq['completed'] == pq['insufficient'] == pq['first_length'] == 1
                and pq['required'] > 1 and pq['last_error'] == K.Q.INSUFFICIENT_BUFFER
                and pq['tls_created'] == pq['tls_freed'] == 1, 'Different pre-retry stop')
    row = dict(method=uid, class_id=cid, owner=J.OWNER, name=MEMBER['name'], descriptor='()I', access=265,
               class_sha256=native['origin']['sha256'], loader='vanilla-application', source_id=J.JAR,
               operation=11, diagnostic_row=diag['row'])
    return dict(verified=True, original_declaration=True, entries=[row], callers=callers, jar=jar,
                original_caller_inferred=False, full_game_ready=False)


def validate(binding):
    row, = binding['entries']
    callers = binding['callers']
    require(binding['verified'] and binding['original_declaration'] and binding['jar']['digest']['sha256'] == J.JAR_SHA
            and row['source_id'] == J.JAR and row['owner'] == J.OWNER and row['loader'] == 'vanilla-application'
            and row['name'] == 'getLastError' and row['descriptor'] == '()I' and row['access'] == 265
            and row['operation'] == 11 and row['diagnostic_row'] > 0 and type(row['method']) is int and row['method'] > 0
            and type(row['class_id']) is int and row['class_id'] > 0, 'Unexpected Native.getLastError declaration')
    require(tuple(c['descriptor'] for c in callers) == DESCRIPTORS and len({c['UID'] for c in callers}) == 2
            and all(c['PC'] == 0 and c['constant'] == 3 and c['opcode'] == 184 and c['member'] == MEMBER
                    and c['name'] == 'invoke' and c['class_id'] == callers[0]['class_id']
                    and c['code_sha256'] == sha256(bytes.fromhex('b80003b80004b0')).hexdigest() for c in callers),
            'Unexpected error getter site')
    return row


def install(selection, binding, reference, retired):
    row = validate(binding)
    key = str(row['method'])
    symbol = 'boom_m' + key
    pending = list(selection['unprovided_diagnostic_symbols'])
    natives = dict(selection['selected_runtime_provider_natives'])
    require(key not in selection['selected_methods'] and key not in natives and pending.count(symbol) == 1
            and retired['verified'] and [(r['symbol'], r['row']) for r in retired['retired']]
            == [(symbol, row['diagnostic_row'])], 'Wrong native diagnostic retirement')
    pending.remove(symbol)
    natives[key] = dict(row, family='jna_last_error', qualified_Source=reference)
    return dict(selection, selected_runtime_provider_natives=natives, unprovided_diagnostic_symbols=pending)


def project(previous, binding):
    row = validate(binding)
    uid = row['method']
    require(previous.startswith('option casemap:none\n') and previous.endswith('\nEND\n')
            and previous.count(K.KERNEL.read_text('utf8')) == 1 and f'boom_m{uid} PROC' not in previous
            and SERVICE not in previous and f'EXTERN boom_trace_method{uid}:' not in previous,
            'Expected the qualified processor query owner')
    previous = K.replace_once(previous, '051504E4Ah,1,96,2', '051504E4Ah,2,96,3')
    previous = K.replace_once(previous, 'jpq_reserved DWORD 0', 'jpq_direct_reads DWORD 0')
    previous = K.replace_once(previous, 'option casemap:none\n',
                              f'option casemap:none\nEXTERN boom_trace_method{uid}:BYTE\n')
    leaf = J.R.native_adapter(uid, row['class_id'], J.MODULE, SERVICE, row['operation'])
    return (previous[:-4] + KERNEL.read_text('utf8') + f'\nPUBLIC boom_m{uid},boom_m{uid}_native\n'
            + leaf + 'END\n')


def decode(data):
    """Check the extended report, allowing repeated direct reads of a saved value."""
    require(len(data) == 96, 'Expected extended processor report')
    words = list(struct.unpack('<24I', data))
    require(words[:4] == [0x51504e4a, 2, 96, 3], 'Wrong processor query and last error ABI')
    direct = words[23]
    require(direct <= words[13] <= words[5] <= words[4] and (not direct or words[11] or words[12]),
            'Direct read without a saved error')
    # All v1 checks apply to the query and indirect read subset. Direct
    # reads can outnumber failures, so remove them from the three totals.
    base = words.copy()
    base[1], base[3], base[23] = 1, 2, 0
    for index in (4, 5, 13):
        base[index] -= direct
    if direct and not base[13]:
        base[20] = 0
    result = K.decode(struct.pack('<24I', *base))
    del result['reserved']
    result.update(abi=2, signatures=3, requests=words[4], completed=words[5], error_reads=words[13],
                  returned_error=words[20], direct_reads=direct)
    return result
