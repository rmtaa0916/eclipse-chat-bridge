"""Private stdio worker launched only by the authenticated native dispatcher."""
import json, os, pathlib, select, sys
from session_adapter import Pool, ROOT, NAMES
def main():
    pool=Pool(pathlib.Path(os.environ.get('ECLIPSE_SCULTA_ROOT',str(ROOT))))
    try:
        while True:
            if not select.select([sys.stdin.buffer],[],[],20)[0]:
                pool.reap();continue
            raw=sys.stdin.buffer.readline(65537)
            if not raw:return
            if len(raw)>65536:raise ValueError('request too large')
            try:
                r=json.loads(raw);a=r['arguments']
                if set(a)!={'project','operation','args'}:raise ValueError('invalid envelope')
                result=pool.call(a['project'],a['operation'],r['name'],a['args'])
                result={'content':[{'type':'text','text':json.dumps(result,separators=(',',':'))}],'isError':bool(result['result'].get('isError'))}
            except (ValueError,RuntimeError,TimeoutError,KeyError,TypeError) as e:
                result={'content':[{'type':'text','text':str(e)[:250]}],'isError':True}
            encoded=json.dumps(result,separators=(',',':'))
            if len(encoded.encode('utf-8'))+1>1048576:
                result={'content':[{'type':'text','text':'RESULT_TOO_LARGE_FOR_MCP_TRANSPORT; recover the exact durable operation ID without replay'}],'isError':True}
                encoded=json.dumps(result,separators=(',',':'))
            print(encoded,flush=True)
    finally:pool.close()
def owner_maintenance(argv):
    if not os.isatty(0) or not os.isatty(1) or os.tcgetpgrp(0)!=os.getpgrp():
        raise SystemExit('foreground owner terminal required')
    if len(argv) not in (2,4) or argv[0] not in ('pending','abandon'):
        raise SystemExit('usage: worker.py pending PROJECT | abandon PROJECT OP FINGERPRINT')
    pool=Pool(pathlib.Path(os.environ.get('ECLIPSE_SCULTA_ROOT',str(ROOT))))
    try:
        if argv[0]=='pending' and len(argv)==2:
            print(json.dumps(pool.pending_operations(argv[1]),indent=2))
        elif argv[0]=='abandon' and len(argv)==4:
            pool.reconcile_abandoned(*argv[1:])
            print('OWNER_ABANDONED_UNCERTAIN_NO_REPLAY')
        else:raise SystemExit('invalid maintenance arguments')
    finally:pool.close()
if __name__=='__main__':
    if len(sys.argv)>1:owner_maintenance(sys.argv[1:])
    else:main()
