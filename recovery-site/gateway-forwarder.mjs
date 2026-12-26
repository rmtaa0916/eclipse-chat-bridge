// Thin Site MCP backend adapter; not a standalone server or deployed plugin.
// Invoke ONLY inside the existing authenticated private Sites /mcp handler.
// Never store a V3 client signing key here. Authority remains in Rust gateway.
const encoder = new TextEncoder();
const REQUEST_DOMAIN = "ECLIPSE_INSTANT_SITE_GATEWAY_V1\n";
const REPLY_DOMAIN = "ECLIPSE_INSTANT_SITE_REPLY_V1\n";
const MAX_REPLY = 512 * 1024;
const idOK = s => typeof s === "string" && /^[A-Za-z0-9][A-Za-z0-9_-]{7,63}$/.test(s);
const hexOK = s => typeof s === "string" && /^[0-9a-f]{64}$/.test(s);
function pathOK(s) {
  return typeof s === "string" && s.length <= 240 && s.length > 0 &&
    s.split("/").every(p => /^[A-Za-z0-9_-][A-Za-z0-9_.-]*$/.test(p) &&
      !["credentials","secrets","keys","tokens","node_modules"].includes(p.toLowerCase()) &&
      ![".pem",".key",".der"].some(x => p.toLowerCase().endsWith(x)));
}
function bytes(s) { if (!hexOK(s)) throw new Error("Missing protected gateway credential."); return Uint8Array.from(s.match(/../g), p=>parseInt(p,16)); }
function hex(value) { return Array.from(new Uint8Array(value), b=>b.toString(16).padStart(2,"0")).join(""); }
function exactKeys(a, names) { return a && typeof a==="object" && !Array.isArray(a) &&
  Object.keys(a).length === names.length && names.every(n=>Object.hasOwn(a,n)); }
async function readBounded(response) {
  const len=response.headers.get("content-length");
  if(len!==null&&(!/^\d+$/.test(len)||Number(len)>MAX_REPLY))throw new Error("Gateway response exceeds bound.");
  const reader=response.body?.getReader();
  if(!reader)throw new Error("Missing gateway reply.");
  const parts=[];let n=0;
  try{
    for(;;){const {value,done}=await reader.read();if(done)break;n+=value.byteLength;if(n>MAX_REPLY)throw new Error("Gateway response exceeds bound.");parts.push(value);}
  }finally{await reader.cancel().catch(()=>{});}
  const all=new Uint8Array(n);let i=0;for(const p of parts){all.set(p,i);i+=p.length;}
  return JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(all));
}
function originOf(value) {
  const url=new URL(value);
  if(url.protocol!=="https:"||url.origin!==value||url.username||url.password||url.port||url.pathname!=="/"||url.search||url.hash)
      throw new Error("Owner gateway origin not configured.");
  return url.origin;
}
export async function forwardEclipseTool({request,env,tool,args,fetcher=fetch,now=Math.floor(Date.now()/1000)}) {
  // Site runtime, not user parameters, supplies validated identity headers.
  const owner=request.headers.get("oai-authenticated-user-id");
  if(!owner||owner!==env.ECLIPSE_OWNER_ID)throw new Error("Gateway owner authorization required.");
  const site=env.ECLIPSE_SITE_ID;
  if(typeof site!=="string"||!site||!env.ECLIPSE_GATEWAY_ORIGIN)throw new Error("Protected Rust gateway not connected.");
  const origin=originOf(env.ECLIPSE_GATEWAY_ORIGIN);
  const material=bytes(env.ECLIPSE_GATEWAY_SECRET_HEX);
  if(material.every(x=>x===0))throw new Error("Protected gateway credential not configured.");
  const key=await crypto.subtle.importKey("raw",material,{name:"HMAC",hash:"SHA-256"},false,["sign","verify"]);
  let method,root_alias=null,relative=null;
  if(tool==="eclipse_native_list"){
    if(!exactKeys(args,["id","root_alias","relative"])||args.root_alias!==env.ECLIPSE_NATIVE_ROOT||
      !pathOK(env.ECLIPSE_NATIVE_PREFIX)||!pathOK(args.relative)||
      !(args.relative===env.ECLIPSE_NATIVE_PREFIX||args.relative.startsWith(env.ECLIPSE_NATIVE_PREFIX+"/")))
      throw new Error("Request is outside the owner-enrolled list scope.");
    method="native_list";root_alias=args.root_alias;relative=args.relative;
  }else if(tool==="eclipse_status"){
    if(!exactKeys(args,["id"]))throw new Error("Exact request ID required.");
    method="status";
  }else throw new Error("Unsupported gateway tool.");
  if(!idOK(args.id))throw new Error("Invalid request ID.");
  const nonce=hex(crypto.getRandomValues(new Uint8Array(32)));
  // Field order exactly matches the Rust typed frame.
  const body_json=JSON.stringify({version:1,site_id:site,owner,method,request_id:args.id,root_alias,relative,
    issued_at:now,expires_at:now+60,nonce});
  const mac=hex(await crypto.subtle.sign("HMAC",key,encoder.encode(REQUEST_DOMAIN+body_json)));
  let response,reply;
  try{
    response=await fetcher(origin+"/instant-v3/v1",{method:"POST",headers:{"Content-Type":"application/json","Accept":"application/json"},
      body:JSON.stringify({body_json,mac}),redirect:"error",cache:"no-store",signal:AbortSignal.timeout(25000)});
    if(!response.ok)throw new Error("Gateway admission unavailable.");
    reply=await readBounded(response);
  }catch(_){throw new Error("Gateway outcome unknown; use status with the same request ID. Do not resubmit.");}
  if(!exactKeys(reply,["body_json","mac"])||typeof reply.body_json!=="string"||!hexOK(reply.mac)||
    !(await crypto.subtle.verify("HMAC",key,bytes(reply.mac),encoder.encode(REPLY_DOMAIN+reply.body_json))))
    throw new Error("Unauthenticated gateway reply; use same-ID status.");
  const v=JSON.parse(reply.body_json);
  if(!exactKeys(v,["version","nonce","status"])||v.version!==1||v.nonce!==nonce||
    !exactKeys(v.status,["id","state","receipt_digest","receipt_json"])||v.status.id!==args.id||
    !["DISPATCHING","SUBMITTED","ADMITTED","UNCERTAIN","COMPLETE","FAILED","EXPIRED_UNADMITTED"].includes(v.status.state)||
    (["COMPLETE","FAILED"].includes(v.status.state)?(!hexOK(v.status.receipt_digest)||typeof v.status.receipt_json!=="string"):v.status.receipt_digest!==null||v.status.receipt_json!==null))
    throw new Error("Gateway reply binding refused; use same-ID status.");
  if(v.status.receipt_json!==null){
    const digest=hex(await crypto.subtle.digest("SHA-256",encoder.encode(v.status.receipt_json)));
    const receipt=JSON.parse(v.status.receipt_json);
    if(digest!==v.status.receipt_digest||receipt.request_id!==args.id||
      receipt.status!==(v.status.state==="COMPLETE"?"completed":"failed"))
      throw new Error("Verified receipt binding refused; use same-ID status.");
  }
  return v.status;
}
