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
            print(json.dumps(result,separators=(',',':')),flush=True)
    finally:pool.close()
if __name__=='__main__':main()
