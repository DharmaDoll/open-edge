import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from open_edge.collectors import ToolRunner, lock_tools
from open_edge.model import Config


class CliTests(unittest.TestCase):
    def test_normal_entry_point(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = subprocess.run([sys.executable,'-m','open_edge','run','--config','fixtures/config.toml','--fixture','fixtures/day1.json','--date','2026-01-01','--output',temporary],capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            data=json.loads(result.stdout)
            self.assertIn('RUN開始 ' + data['run_id'], result.stderr)
            self.assertIn('保存完了', result.stderr)
            self.assertIn('RUN終了 ' + data['run_id'] + ' success', result.stderr)
            self.assertTrue(Path(data['report']).is_file())
            result = subprocess.run([sys.executable,'-m','open_edge','report','--output',temporary,'--through','2026-01-03'],capture_output=True,text=True)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn('実行なし',(Path(temporary)/'reports/days/2026-01-02.html').read_text())

    def test_tool_lock_and_tampering(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory=Path(temporary)
            binary=directory/'tool'
            binary.write_text('#!/bin/sh\nexit 0\n')
            binary.chmod(0o700)
            config=Config.load('fixtures/config.toml')
            config.tools={name:str(binary) for name in ('subfinder','dnsx','naabu','httpx')}
            config.tools['lock']=str(directory/'tools.json')
            def cmd(args, **kwargs):
                return (0,'-collect-sources -rcode -exclude-type -scan-type -no-fallback-scheme v1.2.3','')
            with patch('open_edge.collectors.command',side_effect=cmd):
                lock_tools(config,Path(config.tools['lock']))
            runner=ToolRunner(config,directory)
            binary.write_text('#!/bin/sh\nexit 1\n')
            with patch('open_edge.collectors.command',side_effect=AssertionError('changed binary executed')):
                self.assertIsNone(runner.run('naabu',['8.8.8.8'],['-p','443']))
            self.assertEqual(runner.records[0]['status'],'failed')

    def test_collector_through_real_subprocess_boundary(self):
        from open_edge.cli import execute
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            executable = directory/'mock_pd'
            executable.write_text('''#!''' + sys.executable + '''
import json, pathlib, sys
args = sys.argv[1:]
if '-h' in args:
    print('-collect-sources -rcode -exclude-type -scan-type -no-fallback-scheme')
    raise SystemExit()
if '-version' in args:
    print('v1.2.3')
    raise SystemExit()
flag = '-dL' if '-dL' in args else '-l'
names = pathlib.Path(args[args.index(flag)+1]).read_text().splitlines()
if '-dL' in args:
    print(json.dumps({'host':'a.example.test','sources':['fixture']}))
elif '-rcode' in args:
    kind = next(k for k in ['a','aaaa','cname'] if '-'+k in args)
    for name in names:
        print(json.dumps({'host':name,'status_code':'NOERROR',kind:['8.8.8.8'] if kind=='a' else []}))
elif '-p' in args:
    print(json.dumps({'ip':'8.8.8.8','port':443}))
else:
    assert '-nfs' in args and '-sni' in args
    assert names == ['https://8.8.8.8:443/']
    print(json.dumps({'host_ip':'8.8.8.8','status_code':200,'title':'Portal','body_preview':'Sign in'}))
''')
            executable.chmod(0o700)
            config = Config.load('fixtures/config.toml')
            config.tcp_ports = config.web_ports = [443]
            config.tools = {tool:str(executable) for tool in ('subfinder','dnsx','naabu','httpx')}
            config.tools['lock'] = str(directory/'tools.json')
            lock_tools(config, Path(config.tools['lock']))
            code, run_id = execute(config,directory/'out','2026-01-01')
            self.assertEqual(code,0)
            report = (directory/'out/reports/runs'/f'{run_id}.html').read_text()
            self.assertIn('Portal',report)
            self.assertIn('Sign in',report)
            self.assertIn('v1.2.3',report)
