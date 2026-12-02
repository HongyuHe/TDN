"""Expose a terminal and image reader restricted to one isolated audit container."""

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from supervisor_transport import call

EXECUTOR = """
import json,subprocess,sys,time
r=json.load(sys.stdin)
prefix=['sudo','-n','docker','exec','-i','--user','10001:10001','--workdir','/work',r['container']]
start=time.monotonic()
p=subprocess.run(prefix+['timeout','--signal=TERM','--kill-after=5s',str(r['timeout']),'bash','-lc',r['command']],
                 input=b'',capture_output=True,timeout=r['timeout']+15)
folder='/work/.command-output'
subprocess.run(prefix+['mkdir','-p',folder],capture_output=True,check=True)
paths={}
for label,data in [('stdout',p.stdout),('stderr',p.stderr)]:
 path=folder+'/'+r['id']+'.'+label
 q=subprocess.run(prefix+['tee',path],input=data,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
 if q.returncode:raise RuntimeError('Could not retain command output')
 paths[label]=path
print(json.dumps(dict(exit_code=p.returncode,stdout=p.stdout.decode(errors='replace'),
                     stderr=p.stderr.decode(errors='replace'),seconds=time.monotonic()-start,output_files=paths)))
"""
IMAGE = """
import base64,json,sys
from pathlib import Path
from io import BytesIO
from PIL import Image
p=Path(sys.argv[1]).resolve()
if not any(p.is_relative_to(Path(root)) for root in ['/input','/work','/tmp']):
 raise ValueError('Images must be inside the audit inputs or work directories')
im=Image.open(p).convert('RGB')
im.thumbnail((1800,1800))
out=BytesIO();im.save(out,format='PNG')
print(base64.b64encode(out.getvalue()).decode())
"""


def tool_specs():
    return [
        {"name":"execute","description":
         "Run shell commands inside the isolated Linux audit environment. Read all supplied files under /input. "
         "Write and execute scripts under /work. Python with PDF and data-analysis libraries, pdftotext, pdftoppm, "
         "jq, rg, sqlite3 and standard shell utilities are installed. The environment has no network access. "
         "Complete stdout and stderr are saved under /work/.command-output. Very long responses include a path "
         "to the full output, which remains readable with subsequent commands.",
         "inputSchema":{"type":"object","properties":{"command":{"type":"string"},
                         "timeout_seconds":{"type":"integer","minimum":1,"maximum":900}},
                        "required":["command"],"additionalProperties":False},
         "annotations":{"readOnlyHint":False,"destructiveHint":False,"openWorldHint":False}},
        {"name":"image","description":"View a local image, including a PDF page rendered by a shell command, inside /input, /work or /tmp.",
         "inputSchema":{"type":"object","properties":{"path":{"type":"string"}},
                        "required":["path"],"additionalProperties":False},
         "annotations":{"readOnlyHint":True,"destructiveHint":False,"openWorldHint":False}},
    ]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host",required=True)
    parser.add_argument("--container",required=True)
    parser.add_argument("--log",type=Path,required=True)
    args=parser.parse_args()
    if args.host!="hy@pc16.cloudlab.umass.edu" or not re.fullmatch(r"tdn-audit-[a-f0-9]{24}",args.container):
        raise ValueError("Unknown isolated audit container")
    args.log.mkdir(parents=True,exist_ok=True)
    count=0
    for line in sys.stdin:
        request=json.loads(line)
        if "id" not in request:
            continue
        method=request.get("method")
        if method=="initialize":
            result={"protocolVersion":request["params"]["protocolVersion"],
                    "capabilities":{"tools":{}},"serverInfo":{"name":"sandbox","version":"1"}}
        elif method=="tools/list":
            result={"tools":tool_specs()}
        elif method=="tools/call":
            count+=1
            identifier=f"{time.time_ns()}-{count:05d}"
            params=request["params"]
            name=params["name"]
            arguments=params.get("arguments",{})
            started=time.monotonic()
            outcome={}
            try:
                if name=="execute":
                    command=arguments["command"]
                    if not isinstance(command,str) or not command:
                        raise ValueError("A shell command is required")
                    timeout=int(arguments.get("timeout_seconds",120))
                    if not 1<=timeout<=900:
                        raise ValueError("Command timeout must be between 1 and 900 seconds")
                    payload=dict(container=args.container,command=command,timeout=timeout,id=identifier)
                    r=call(args.host,["python3","-c",EXECUTOR],data=json.dumps(payload).encode(),timeout=timeout+40)
                    if r.returncode:
                        raise RuntimeError(r.stderr.decode(errors="replace")[-1600:])
                    outcome=json.loads(r.stdout)
                    (args.log/(identifier+".json")).write_text(json.dumps(outcome,ensure_ascii=False))
                    visible=dict(outcome)
                    for key in ("stdout","stderr"):
                        if len(visible[key])>120000:
                            visible[key]=visible[key][:120000]+"\nRemaining output is in "+outcome["output_files"][key]
                    result={"content":[{"type":"text","text":json.dumps(visible,ensure_ascii=False)}]}
                elif name=="image":
                    r=call(args.host,["sudo","-n","docker","exec","--user","10001:10001",args.container,
                                     "python3","-c",IMAGE,arguments["path"]],data=None,timeout=45)
                    if r.returncode:
                        raise RuntimeError(r.stderr.decode(errors="replace")[-1400:])
                    raw=base64.b64decode(r.stdout.strip(),validate=True)
                    (args.log/(identifier+".png")).write_bytes(raw)
                    outcome={"image_sha256":hashlib.sha256(raw).hexdigest(),"bytes":len(raw)}
                    result={"content":[{"type":"image","mimeType":"image/png","data":r.stdout.decode().strip()}]}
                else:
                    raise ValueError("Unknown sandbox operation")
            except Exception as exc:
                outcome={"error":str(exc)}
                result={"content":[{"type":"text","text":str(exc)}],"isError":True}
            record=dict(id=identifier,utc=datetime.now(timezone.utc).isoformat(),tool=name,
                        arguments=arguments,seconds=time.monotonic()-started,
                        result=outcome,transport_error=bool(result.get("isError")))
            with (args.log/"actions.jsonl").open("a") as out:
                out.write(json.dumps(record,ensure_ascii=False)+"\n")
        elif method in ("resources/list","resources/templates/list","prompts/list","ping"):
            keys={"resources/list":"resources","resources/templates/list":"resourceTemplates","prompts/list":"prompts"}
            result={keys[method]:[]} if method in keys else {}
        else:
            print(json.dumps({"jsonrpc":"2.0","id":request["id"],"error":{"code":-32601,"message":"Unknown method"}}),flush=True)
            continue
        print(json.dumps({"jsonrpc":"2.0","id":request["id"],"result":result},ensure_ascii=False),flush=True)


if __name__=="__main__":
    main()
