"""Development-only JDK reference for native-query metadata, not game startup."""
from pathlib import Path
import argparse
import importlib.util
import json
import subprocess

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('simple_name_jdk_API',ROOT/'scripts/class-simple-binary-name-source.py')
T=load('simple_name_jdk_Classfile',ROOT/'tests/class_simple_binary_name_source.py')

def run(args):
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    fixture=ROOT/'tests/fixtures/SimpleBinaryNameFixture.java';jdk=args.java_home.resolve();java,javac=jdk/'bin/java.exe',jdk/'bin/javac.exe';classes=out/'classes';classes.mkdir()
    inputs=[F.A.artifact(p)for p in [__file__,F.__file__,T.__file__,fixture,java,javac,jdk/'release',jdk/'lib/modules']]
    commands=[]
    def command(name,argv):
        with(out/(name+'.log')).open('xb')as stdout,(out/(name+'.stderr.log')).open('xb')as stderr:
            r=subprocess.run(argv,stdout=stdout,stderr=stderr,creationflags=subprocess.CREATE_NO_WINDOW,timeout=60)
        assert r.returncode==0,name;commands.append(dict(argv=argv,exit_code=0,CreateNoWindow=True));return out/(name+'.log')
    command('javac',[str(javac),'-encoding','UTF-8','-d',str(classes),str(fixture)])
    twins=[]
    for text in ['First','Second']:
        p=out/(text+'.class');p.write_bytes(T.blob(name='fixtures/Twin$X',simple=list(map(ord,text))));twins.append(p)
    observed=[]
    for compact in [True,False]:
        raw=out/('compact'if compact else'wide');raw.mkdir()
        log=command('reference-'+str(compact),[str(java),'-XX:'+('+'if compact else'-')+'CompactStrings','--add-opens','java.base/java.lang=ALL-UNNAMED','-cp',str(classes),'fixtures.SimpleBinaryNameFixture',str(raw),*map(str,twins)])
        rows=[json.loads(line)for line in log.read_text('utf8').splitlines()];assert len(rows)==14
        for row in rows:
            if row['primitive']or row['array']:expected=None
            else:
                data=(raw/(str(row['id'])+'.class')).read_bytes();parsed=F.I.Source(data);record=F.parse(data,parsed.name);expected=record['utf16']if record['state']==2 else None
            actual=None if row['utf16']is None else[int(row['utf16'][i:i+4],16)for i in range(0,len(row['utf16']),4)]
            assert actual==expected and row['fresh'],row
            if actual is not None:assert row['coder']==(0 if compact and max(actual,default=0)<=255 else 1)
        assert rows[0]['utf16']is None and rows[4]['utf16']is None and rows[6]['utf16']is None
        assert rows[-2]['utf16']!=rows[-1]['utf16']and rows[-2]['utf16']is not None
        observed.append(dict(compact=compact,rows=rows,raw_Classfiles=[F.A.artifact(p)for p in raw.glob('*.class')]))
    for ref in inputs:F.A.checked(ref)
    result=dict(verified=True,reference_cases=28,observed=observed,commands=commands,inputs=inputs,
                scope='Only private Class native metadata semantics and fresh String/coder behavior',JVM_reference_only=True,JVM_game_fallback=False,full_game_ready=False)
    with(out/'verification.json').open('x',encoding='utf8')as f:json.dump(result,f,indent=2);f.write('\n')
    print(json.dumps(dict(verified=True,reference_cases=28,proof=F.A.artifact(out/'verification.json'))),flush=True)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--java-home',type=Path,required=True);p.add_argument('--output',type=Path,required=True);run(p.parse_args())
