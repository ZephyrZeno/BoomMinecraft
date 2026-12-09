"""Execute actual ASM query core; controlled provider != a Java native test.

Real Winsock numeric-loopback tests run in a separately linked image without
provider/allocator substitutes. No public DNS, Java host, game or account.
"""
from pathlib import Path
import argparse
import concurrent.futures
import ctypes as C
import faulthandler
import importlib.util
import ipaddress
import json
import random
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('resolver_native_source', ROOT / 'scripts/inet-resolver-query-source.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
Q = C.c_uint64
D = C.c_uint32


class Request(C.Structure):
    _fields_ = [('magic', D), ('abi', D), ('size', D), ('operation', D),
                ('hostname', C.c_void_p), ('owner', C.c_void_p), ('policy', D), ('reserved', D),
                ('zeros', Q * 3)]


class Result(C.Structure):
    _fields_ = [('status', D), ('error', D), ('rows', C.c_void_p), ('heap', C.c_void_p),
                ('count', D), ('v4', D), ('v6', D), ('family', D), ('capacity', Q),
                ('os_status', D), ('lease_status', D), ('free_error', D), ('primary', D)]


class Addrinfo(C.Structure):
    _fields_ = [('flags', D), ('family', D), ('socktype', D), ('protocol', D),
                ('length', Q), ('canon', C.c_void_p), ('address', C.c_void_p), ('next', C.c_void_p)]


def run(args):
    A = F.A
    machine_ref = A.artifact(args.machine)
    machine = json.loads(A.checked(machine_ref).read_bytes())
    source = json.loads(A.checked(machine['source']).read_bytes())
    proof = json.loads(A.checked(source['definition']).read_bytes())
    unit, = machine['units']
    assert unit['complete_COFF_equal'] and A.checked(unit['assembly']).read_text('utf8') == F.assembly(proof)
    for ref in source['inputs']:
        A.checked(ref)
    assert C.sizeof(Request) == C.sizeof(Result) == 64 and C.sizeof(Addrinfo) == 48
    out = args.output.resolve()
    assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True)
    platform = ROOT / 'native/providers/builtin_net_platform.asm.inc'
    fixture = ROOT / 'tests/fixtures/inet_resolver_query_peers.asm'
    net = platform.read_text('utf8')
    names = ['head', 'os_status', 'os_error', 'queries', 'provider_frees', 'alloc_fail',
             'free_fail', 'allocations', 'frees', 'release_fail', 'service']
    tool = Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
    commands, dlls = [], []
    for controlled in (True, False):
        folder = out / ('controlled' if controlled else 'real')
        folder.mkdir()
        data = ('option casemap:none\n.data\nALIGN 8\nPUBLIC test_net\n'
                'test_net DWORD 04D54454Eh,2\n QWORD 0\n'
                ' DWORD 0,0,0,0\n DWORD 0,0,0,0\n QWORD 0,0,0\n DWORD 0,0\n')
        # Explicit, reversible test-only symbol projection, not game Source.
        projected = net.replace('boom_builtin_net_platform_release', 'test_real_release') if controlled else net
        if controlled:
            assert projected.replace('test_real_release', 'boom_builtin_net_platform_release') == net
        assembly = folder / 'peers.asm'
        assembly.write_text(data + projected + '\n' + (fixture.read_text('utf8') if controlled else '') + '\nEND\n',
                            encoding='utf8', newline='\n')
        exports = ['boom_inet_resolver_query', 'boom_inet_resolver_release', 'boom_builtin_net_platform_start',
                   'boom_builtin_net_platform_close', 'test_net']
        if controlled:
            exports += ['test_' + name for name in names] + ['test_hints','test_real_alloc','test_real_free']
        for label, argv in [
            ('assemble', [str(tool/'ml64.exe'), '/nologo', '/c', '/Fo' + str(folder/'peers.obj'), str(assembly)]),
            ('link', [str(tool/'link.exe'), '/nologo', '/DLL', '/NOENTRY', '/NODEFAULTLIB', '/MACHINE:X64',
                      '/OUT:' + str(folder/'query.dll'), str(folder/'peers.obj'), str(A.checked(unit['object'])),
                      *[str(A.checked(ref)) for ref in source['libraries']]] + ['/EXPORT:' + name for name in exports])]:
            with (folder/(label+'.log')).open('xb') as log:
                process = subprocess.run(argv, stdout=log, stderr=subprocess.STDOUT,
                                         creationflags=subprocess.CREATE_NO_WINDOW, timeout=90)
            assert process.returncode == 0, str(folder / (label+'.log'))
            commands.append(dict(argv=argv, exit_code=0, CreateNoWindow=True))
        dll = C.WinDLL(str(folder/'query.dll'))
        dll.boom_inet_resolver_query.argtypes, dll.boom_inet_resolver_query.restype = [C.c_void_p,C.c_void_p], D
        dll.boom_inet_resolver_release.argtypes, dll.boom_inet_resolver_release.restype = [C.c_void_p], D
        dll.boom_builtin_net_platform_start.argtypes, dll.boom_builtin_net_platform_start.restype = [C.c_void_p,D], D
        dll.boom_builtin_net_platform_close.argtypes, dll.boom_builtin_net_platform_close.restype = [C.c_void_p], D
        dlls.append(dll)
    fake, real = dlls
    # Controlled allocator peers invoke the actual OS targets supplied by the
    # fixture host. The production core object and its relocations are intact.
    kernel32=C.WinDLL('kernel32',use_last_error=True)
    Q.in_dll(fake,'test_real_alloc').value=C.cast(kernel32.HeapAlloc,C.c_void_p).value
    Q.in_dll(fake,'test_real_free').value=C.cast(kernel32.HeapFree,C.c_void_p).value
    globals_ = {name: Q.in_dll(fake, 'test_' + name) for name in names}
    owner = (C.c_ubyte * 80).in_dll(fake, 'test_net')
    real_owner = (C.c_ubyte * 80).in_dll(real, 'test_net')
    host = C.create_string_buffer(b'127.0.0.1')
    flags = proof['policy']['flags']
    cases = []

    def check(name, condition):
        assert condition, name
        cases.append(name)

    def request(op=1, policy=0, own=owner, hostname=host):
        return Request(0x51534e44,1,64,op,C.addressof(hostname),C.addressof(own),policy,0,(Q*3)())

    def provider(rows):
        # Retain backing buffers and nodes across the entire native call.
        nodes, addresses = [], []
        for family, packed, scope in rows:
            raw = bytearray(16 if family == 2 else 28)
            struct.pack_into('<H', raw, 0, family)
            raw[4:8] = packed if family == 2 else raw[4:8]
            if family == 23:
                raw[8:24] = packed
                struct.pack_into('<I',raw,24,scope)
            addr = C.create_string_buffer(bytes(raw))
            addresses.append(addr)
            nodes.append(Addrinfo(0,family,1,6,len(raw),None,C.addressof(addr),None))
        for i in range(len(nodes)-1):
            nodes[i].next = C.addressof(nodes[i+1])
        globals_['head'].value = C.addressof(nodes[0]) if nodes else 0
        return nodes, addresses

    def decoded(result):
        rows = []
        for i in range(result.count):
            raw = C.string_at(result.rows + i*40, 40)
            family, length = struct.unpack_from('<II',raw)
            assert length == (16 if family == 2 else 28) and raw[28:] == b'\0'*12
            if family == 2:
                assert raw[12:24] == b'\0'*12
            rows.append((family, raw[8:12] if family == 2 else raw[8:24], struct.unpack_from('<I',raw,24)[0]))
        assert result.v4 + result.v6 == result.count
        return rows

    def oracle(rows, op, policy):
        unique, seen = [], set()
        for family, packed, scope in rows:
            key = family, packed
            if key not in seen:
                seen.add(key)
                unique.append((family,packed,scope if family == 23 else 0))
        if op and policy & flags['IPV6_FIRST']:
            unique.sort(key=lambda row: row[0] != 23)
        elif op and policy & flags['IPV4_FIRST']:
            unique.sort(key=lambda row: row[0] != 2)
        return unique

    def reset():
        for name in ('head','os_status','os_error','alloc_fail','free_fail','release_fail'):
            globals_[name].value = 0

    assert fake.boom_builtin_net_platform_start(C.byref(owner),0) == 0
    assert real.boom_builtin_net_platform_start(C.byref(real_owner),0) == 0
    randomized = 0
    parallel = 0
    try:
        v4a, v4b = ipaddress.ip_address('127.0.0.1').packed, ipaddress.ip_address('192.0.2.1').packed
        v6a, v6b = ipaddress.ip_address('::1').packed, ipaddress.ip_address('2001:db8::1').packed
        mixed = [(23,v6a,7),(2,v4a,0),(23,v6a,9),(2,v4b,0),(23,v6b,0xffffffff),(2,v4a,0)]
        for policy in (0,flags['IPV4_FIRST'],flags['IPV6_FIRST'],flags['IPV4_FIRST']|flags['IPV6_FIRST'],0x80000000):
            reset(); backing = provider(mixed); result = Result(); req = request(policy=policy)
            check('stable dedup and policy '+str(policy), fake.boom_inet_resolver_query(C.byref(req),C.byref(result)) == 0
                  and decoded(result) == oracle(mixed,1,policy) and result.count == 4 and result.capacity == len(mixed)*40)
            old = bytes(result)
            check('reject live-result overwrite '+str(policy), fake.boom_inet_resolver_query(C.byref(req),C.byref(result)) == 3 and bytes(result) == old)
            check('idempotent release '+str(policy), fake.boom_inet_resolver_release(C.byref(result)) == 0
                  and fake.boom_inet_resolver_release(C.byref(result)) == 0 and not result.rows and not result.capacity)
        for op, policy, family, rows in [(0,0xffffffff,2,[(2,v4a,0),(2,v4a,0)]),
            (1,flags['IPV4'],2,[(2,v4a,0)]),(1,flags['IPV6'],23,[(23,v6a,0)]),
            (1,flags['IPV4']|flags['IPV6'],0,mixed),(1,0,0,[])]:
            reset(); backing=provider(rows); result=Result(); req=request(op,policy)
            before=globals_['provider_frees'].value
            status=fake.boom_inet_resolver_query(C.byref(req),C.byref(result))
            hints=bytes((C.c_ubyte*48).in_dll(fake,'test_hints'))
            check('original family hints '+str((op,policy)), status == 0 and decoded(result) == oracle(rows,op,policy)
                  and result.family == family and hints == struct.pack('<II',2,family)+b'\0'*40
                  and globals_['service'].value == 0 and globals_['provider_frees'].value-before == bool(rows))
            assert fake.boom_inet_resolver_release(C.byref(result)) == 0
        reset()
        mapped=ipaddress.ip_address('::ffff:127.0.0.1').packed
        rows=[(23,mapped,0x80000000),(23,mapped,4),(2,v4a,0)]
        nodes,addresses=provider(rows)
        nodes[1].socktype=2;nodes[1].protocol=17
        struct.pack_into('<HI',addresses[1],2,99,0x12345678)
        req=request();result=Result()
        check('mapped IPv6 stays IPv6; scope, port, flow and protocol do not defeat dedup',
              fake.boom_inet_resolver_query(C.byref(req),C.byref(result)) == 0
              and decoded(result)==[(23,mapped,0x80000000),(2,v4a,0)])
        assert fake.boom_inet_resolver_release(C.byref(result))==0
        reset()
        rows=[(2,bytes([192,0,i//256,i%256]),0) for i in range(2048)]
        backing=provider(rows);req=request(op=0);result=Result();before=globals_['allocations'].value
        check('2048 distinct rows in one native allocation',fake.boom_inet_resolver_query(C.byref(req),C.byref(result))==0
              and decoded(result)==rows and result.capacity==2048*40 and globals_['allocations'].value==before+1)
        assert fake.boom_inet_resolver_release(C.byref(result))==0
        for target in ('magic','abi','size','operation','hostname','owner','reserved'):
            reset(); req=request(); setattr(req,target,0 if target not in ('operation','reserved') else 2)
            result=Result(); before=globals_['queries'].value
            check('invalid request '+target, fake.boom_inet_resolver_query(C.byref(req),C.byref(result)) == 3
                  and not result.rows and globals_['queries'].value == before)
        for i in range(3):
            req=request(); req.zeros[i]=1; result=Result()
            check('reserved QWORD '+str(i),fake.boom_inet_resolver_query(C.byref(req),C.byref(result)) == 3 and not result.rows)
        req=request(); before=bytes(req)
        check('overlapping request and result', fake.boom_inet_resolver_query(C.byref(req),C.byref(req)) == 3 and bytes(req)==before)
        result=Result()
        check('null request',fake.boom_inet_resolver_query(None,C.byref(result)) == 3)
        check('null result',fake.boom_inet_resolver_query(C.byref(req),None) == 3)
        check('null release',fake.boom_inet_resolver_release(None) == 3)
        storage=(C.c_ubyte*136)()
        check('misaligned result',fake.boom_inet_resolver_query(C.byref(req),C.addressof(storage)+1) == 3)
        check('misaligned request',fake.boom_inet_resolver_query(C.addressof(storage)+1,C.byref(result)) == 3)
        check('misaligned release',fake.boom_inet_resolver_release(C.addressof(storage)+1) == 3)
        reset(); backing=provider(mixed); req=request(); result=Result()
        globals_['os_status'].value=11001; globals_['os_error'].value=12345
        before=globals_['provider_frees'].value
        check('OS error is not empty success; error precedes cleanup',fake.boom_inet_resolver_query(C.byref(req),C.byref(result)) == 1
              and result.error == 12345 and result.os_status == 11001 and not result.rows
              and globals_['provider_frees'].value==before+1)
        for fault in ('family','length','null-address','socket-family','cycle','requested-family'):
            reset(); nodes,addresses=provider(mixed); req=request(); result=Result()
            if fault=='family': nodes[0].family=17
            elif fault=='length': nodes[0].length=27
            elif fault=='null-address': nodes[0].address=None
            elif fault=='socket-family': C.c_uint16.from_address(nodes[0].address).value=2
            elif fault=='cycle': nodes[-1].next=C.addressof(nodes[0])
            else: req.policy=flags['IPV4']
            before=globals_['provider_frees'].value
            check('malformed provider '+fault,fake.boom_inet_resolver_query(C.byref(req),C.byref(result)) == 3
                  and not result.rows and globals_['provider_frees'].value==before+1)
        reset(); backing=provider(mixed); req=request(); result=Result(); globals_['alloc_fail'].value=1
        check('allocation failure cleanup',fake.boom_inet_resolver_query(C.byref(req),C.byref(result)) == 2
              and not result.rows and not result.heap and not result.capacity)
        reset(); backing=provider(mixed); req=request(); result=Result(); globals_['release_fail'].value=87
        check('lease release failure frees native rows',fake.boom_inet_resolver_query(C.byref(req),C.byref(result)) == 4
              and result.lease_status == 87 and not result.rows)
        reset(); backing=provider(mixed); req=request(); result=Result()
        globals_['release_fail'].value=87; globals_['free_fail'].value=1
        check('cleanup free failure retains retryable ownership',fake.boom_inet_resolver_query(C.byref(req),C.byref(result)) == 5
              and result.rows and result.capacity and result.primary==4 and result.free_error==998)
        ptr=result.rows
        check('repeated free failure preserves owner',fake.boom_inet_resolver_release(C.byref(result)) == 5 and result.rows==ptr and result.primary==4)
        globals_['free_fail'].value=0
        check('retry frees retained allocation',fake.boom_inet_resolver_release(C.byref(result)) == 0 and not result.rows)
        reset(); backing=provider(mixed); req=request(); result=Result()
        assert fake.boom_inet_resolver_query(C.byref(req),C.byref(result)) == 0
        globals_['free_fail'].value=1
        check('explicit release failure retains successful result',fake.boom_inet_resolver_release(C.byref(result)) == 5
              and result.rows and result.primary==0 and result.free_error==998)
        globals_['free_fail'].value=0
        assert fake.boom_inet_resolver_release(C.byref(result)) == 0
        reset(); cold=(C.c_ubyte*80)(); struct.pack_into('<II',cold,0,0x4d54454e,2)
        req=request(own=cold); result=Result(); before=globals_['queries'].value
        check('unstarted NETM never calls provider',fake.boom_inet_resolver_query(C.byref(req),C.byref(result)) == 4
              and result.lease_status and globals_['queries'].value==before)
        rng=random.Random(0x853)
        for i in range(256):
            rows=[rng.choice(mixed) for _ in range(rng.randrange(97))]
            policy=rng.choice([0,flags['IPV4_FIRST'],flags['IPV6_FIRST'],flags['IPV4_FIRST']|flags['IPV6_FIRST']])
            reset(); backing=provider(rows); req=request(policy=policy); result=Result()
            assert fake.boom_inet_resolver_query(C.byref(req),C.byref(result)) == 0 and decoded(result)==oracle(rows,1,policy)
            assert fake.boom_inet_resolver_release(C.byref(result)) == 0
            randomized+=1
        check('controlled allocations equal frees',globals_['allocations'].value==globals_['frees'].value)
        check('controlled lease balance',struct.unpack_from('<I',owner,20)[0]==0)
        # Real DLL: exact numeric loopback only, no DNS or controlled substitutes.
        def numeric(index):
            ipv6=bool(index&1); text=b'::1' if ipv6 else b'127.0.0.1'
            local=C.create_string_buffer(text)
            req=request(policy=flags['IPV6'] if ipv6 else flags['IPV4'],own=real_owner,hostname=local)
            result=Result()
            try:
                status=real.boom_inet_resolver_query(C.byref(req),C.byref(result))
                assert status==0 and decoded(result)==[(23 if ipv6 else 2,ipaddress.ip_address(text.decode()).packed,0)]
                assert result.family==(23 if ipv6 else 2)
                return 1
            finally:
                assert real.boom_inet_resolver_release(C.byref(result))==0 and not result.rows
        check('real Winsock IPv4 numeric',numeric(0)==1)
        check('real Winsock IPv6 numeric',numeric(1)==1)
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            parallel=sum(executor.map(numeric,range(4096)))
        check('real concurrent independent results',parallel==4096 and struct.unpack_from('<I',real_owner,20)[0]==0)
    finally:
        assert fake.boom_builtin_net_platform_close(C.byref(owner))==0
        assert real.boom_builtin_net_platform_close(C.byref(real_owner))==0
    for label,own in [('controlled',owner),('real',real_owner)]:
        check(label+' exactly one WSA startup and cleanup',struct.unpack_from('<I',own,16)[0]==0
              and struct.unpack_from('<QQ',own,48)==(1,1) and struct.unpack_from('<I',own,20)[0]==0)
    images=[]
    for label in ('controlled','real'):
        images.append(dict(kind=label,image=A.artifact(out/label/'query.dll'),object=A.artifact(out/label/'peers.obj'),
                           source=A.artifact(out/label/'peers.asm')))
    receipt=dict(verified=True,cases=len(cases),case_names=cases,randomized_provider_cases=randomized,
        real_numeric_parallel_queries=parallel,workers=8,paired_core_COFF=True,images=images,commands=commands,
        managed_Java_constructor_tests=False,Java_native_entries_bound=False,actual_game_entry_run=False,
        full_game_ready=False,performance_benchmark=False,
        inputs=[A.artifact(__file__),A.artifact(fixture),A.artifact(platform),machine_ref,*source['inputs']])
    path=out/'verification.json'; path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=len(cases),randomized_provider_cases=randomized,
                         real_numeric_parallel_queries=parallel,proof=A.artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--machine',required=True,type=Path)
    parser.add_argument('--output',required=True,type=Path)
    faulthandler.dump_traceback_later(300,exit=True)
    try:
        run(parser.parse_args())
    finally:
        faulthandler.cancel_dump_traceback_later()
