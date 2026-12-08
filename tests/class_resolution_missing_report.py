"""Decode actual post-call bridge observations without changing VM state."""
import struct


def need(value, message):
    if not value: raise ValueError(message)


def verify(raw, spec, plan, known):
    need(spec['qualification_is_test_fixture_only'] is True and spec['production_profile_bound'] is False,
         'This is a construction fixture, not a production loader-profile proof')
    count = len(spec['cases'])
    need(len(raw) == spec['report_bytes'] == 128 + count * 448
         and struct.unpack_from('<4I', raw) == (0x46434c52, 1, len(raw), count), 'Complete bridge fixture report required')
    need(raw[16:48] == raw[48:80], 'All original Main Context bytes must be unchanged')
    need(struct.unpack_from('<3I', raw, 16) == (20, 122, 50646)
         and struct.unpack_from('<Q', raw, 32)[0] == 0, 'Original entry failure/pending must remain observable')
    need(struct.unpack_from('<2I', raw, 80) == (1, 0) and raw[88:128] == bytes(40),
         'Fixture qualification must not assert production admission')
    observations, bases = [], set()
    for i, case in enumerate(spec['cases']):
        at = 128 + i * 448
        row = raw[at:at+448]
        need(struct.unpack_from('<4I', row) == (i, case['row'], case['loader'], case['expected_kind']),
             'Every case must join its original site and expected branch')
        before, after = row[16:48], row[48:80]
        bk, pc, uid, depth, bp, opaque = struct.unpack('<4I2Q', before)
        kind, apc, auid, adepth, pending, aopaque = struct.unpack('<4I2Q', after)
        need((bk, pc, uid, depth, bp) == (case['before_kind'], case['PC'], case['UID'], 0, case['pending']),
             'Original fixture input changed')
        need(not case['force_null_opaque'] or opaque == 0, 'Explicit null opaque Context case missing')
        need(kind == case['expected_kind'] and struct.unpack_from('<Q', row, 80)[0] == 0,
             'Bridge return or error branch differs')
        need((apc, auid, adepth, aopaque) == (pc, uid, depth, opaque), 'Original use-site/depth/opaque changed')
        if not case['positive']:
            need(pending == bp and after[4:] == before[4:] and row[88:] == bytes(360),
                 'Guard failure must not allocate, publish or inspect a replacement Throwable')
            observations.append(dict(index=i, negative_case=case['negative_case'], kind=kind,
                                     first_error_and_full_pending_preserved=True))
            continue
        layout, cause, cause_layout = struct.unpack_from('<3Q', row, 88)
        need(pending and pending != bp and cause and pending != cause, 'Distinct real NCDFE and CNFE objects required')
        base = layout - known['boom_layout4583']
        bases.add(base)
        need(base > 0 and cause_layout - base == known['boom_layout4499'], 'Actual inherited concrete layouts differ')
        rk, rpc, ruid, rd, rp, ro = struct.unpack_from('<4I2Q', row, 112)
        need((rk, rpc, ruid, rd, rp) == (0, 0, 0, 0, 0), 'Original synchronized getCause/getMessage observation failed')
        lengths = struct.unpack_from('<2I', row, 144)
        expected = plan['rows48'][case['row']]
        need(lengths == (expected['internal_length'], expected['binary_length']), 'Original exception message lengths differ')
        need(row[152:160] == bytes(8) and row[416:] == bytes(32), 'Reserved report bytes changed')
        messages = []
        for start, length, name in [(160, lengths[0], expected['internal_name']), (288, lengths[1], expected['binary_name'])]:
            need(0 < length <= 64, 'Bounded fixture message required')
            text = row[start:start+2*length].decode('utf-16-le', errors='surrogatepass')
            need(text == name and row[start+2*length:start+128] == bytes(128-2*length),
                 'Exact source name must survive original Java constructor/field/getter paths')
            messages.append(text)
        observations.append(dict(index=i, UID=uid, PC=pc, kind=kind, pending=pending, cause=cause,
                                 internal_message=messages[0], binary_cause_message=messages[1],
                                 original_normal_getters_succeeded=True, null_opaque=opaque == 0))
    positive_count = sum(r['positive'] for r in spec['cases'])
    need(len(bases) == int(bool(positive_count)), 'One actual image generation required for all construction cases')
    return dict(verified=True, cases=observations, construction_cases=sum(r['positive'] for r in spec['cases']),
                guarded_negative_cases=sum(not r['positive'] for r in spec['cases']),
                actual_original_Java_exception_construction_observed=bool(positive_count), original_Main_Context_unchanged=True,
                production_profile_bound=False, production_graph_installed=False, full_game_ready=False)
