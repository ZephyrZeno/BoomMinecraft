"""Isolated local-JDK/JNI reference, not a game runtime or fallback."""
from pathlib import Path
import argparse
import importlib.util
import json
import subprocess

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('resolver_jnu_reference_source',ROOT/'scripts/inet-resolver-managed-source.py')
F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F)


def run(args):
    A=F.A;out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    jdk=Path('D:/Dev/Java/jdk-21');tool=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
    java=ROOT/'tests/fixtures/InetResolverJnuFixture.java';native=ROOT/'tests/fixtures/inet_resolver_jnu_reference.c'
    kernel=Path('C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64/kernel32.Lib')
    cases=[]
    def case(operation,argument,data):cases.append(dict(id=str(len(cases)),operation=operation,argument=str(argument),data=data))
    def units(text):return text.encode('utf-16be',errors='surrogatepass').hex()
    encodings=[name for name,_ in F.ENCODINGS]+['UTF-16LE','windows-1251','UTF-16BE','invalid-resolver-charset']
    texts=['','node-01','é€\u0080\ufffd','x\ud83d\ude00\ud800z','a\0b']
    for encoding in encodings:
        for text in texts:case('encode',encoding,units(text))
    byte_cases=[b'',b'node-01',b'\xc3\xa9',b'\xc0\x80',b'\xed\xa0\x80',b'\xed\xa0\xbd\xed\xb8\x80',
                b'\xf0\x9f\x98\x80',b'\x80',b'\xe9',b'\xc2',b'\xe0\x80',b'\xff\x81a',b'\xc2x',b'\xe0\x80x']
    for data in byte_cases:case('jni','-',data.hex())
    for status in [0,11001,87,0x7fffffff]:
        for data in byte_cases:case('error',status,data.hex())
    inputs_file=out/'cases.tsv';inputs_file.write_text(''.join('\t'.join([r['id'],r['operation'],r['argument'],r['data']])+'\n'for r in cases),encoding='ascii')
    commands=[]
    for label,argv in [
        ('compile-Java',[str(jdk/'bin/javac.exe'),'-encoding','UTF-8','-d',str(out),str(java)]),
        ('compile-C',[str(tool/'cl.exe'),'/nologo','/c','/TC','/Od','/GS-','/Zl','/I'+str(jdk/'include'),'/I'+str(jdk/'include/win32'),
            '/I'+'C:/Program Files (x86)/Windows Kits/10/Include/10.0.26100.0/um',
            '/I'+'C:/Program Files (x86)/Windows Kits/10/Include/10.0.26100.0/shared',
            '/I'+'C:/Program Files (x86)/Windows Kits/10/Include/10.0.26100.0/ucrt',
            '/I'+'D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/include','/Fo'+str(out/'reference.obj'),str(native)]),
        ('link',[str(tool/'link.exe'),'/nologo','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64',
            '/OUT:'+str(out/'reference.dll'),str(out/'reference.obj'),str(kernel)]),
        ('reference',[str(jdk/'bin/java.exe'),'-Xms16m','-Xmx128m','-cp',str(out),'InetResolverJnuFixture',str(out/'reference.dll'),str(inputs_file)])]:
        with(out/(label+'.log')).open('xb')as stdout,(out/(label+'.stderr.log')).open('xb')as stderr:
            process=subprocess.run(argv,cwd=out,stdout=stdout,stderr=stderr,creationflags=subprocess.CREATE_NO_WINDOW,timeout=120)
        assert process.returncode==0,'Inspect '+str(out/(label+'.stderr.log'))+' and '+str(out/(label+'.log'))
        commands.append(dict(argv=argv,exit_code=0,CreateNoWindow=True,stdout=A.artifact(out/(label+'.log')),stderr=A.artifact(out/(label+'.stderr.log'))))
    rows=[]
    for line in(out/'reference.log').read_text('utf8').splitlines():
        fields=line.split('\t');index=int(fields[0]);assert index==len(rows)
        record=dict(cases[index],result_kind=fields[1])
        if fields[1]=='throw':record.update(exception=fields[2],message_units=fields[3])
        else:record.update(value=fields[2])
        rows.append(record)
    assert len(rows)==len(cases)
    for row in rows:
        if row['operation']=='encode'and row['data'].endswith('006100000062'):
            assert row['result_kind']=='throw'and row['exception']=='java/lang/IllegalArgumentException'
        if row['operation']=='error':assert row['result_kind']=='throw'and row['exception']=='java/net/UnknownHostException'
    result=out/'results.json';result.write_text(json.dumps(dict(verified=True,cases=rows),indent=2)+'\n',encoding='utf8')
    pins=[A.artifact(p)for p in [__file__,java,native,jdk/'release',jdk/'bin/java.exe',jdk/'bin/javac.exe',jdk/'bin/java.dll',jdk/'bin/server/jvm.dll',jdk/'lib/modules',tool/'cl.exe',tool/'link.exe',kernel,inputs_file,out/'reference.dll',out/'reference.obj',out/'InetResolverJnuFixture.class',result]]
    receipt=dict(verified=True,reference_cases=len(rows),isolated_local_JDK_JNU_and_HotSpot_reference=True,
        game_runtime_used=False,DNS_queried=False,full_game_ready=False,commands=commands,result=A.artifact(result),inputs=pins)
    path=out/'verification.json';path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=len(rows),proof=A.artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--output',required=True,type=Path);run(parser.parse_args())
