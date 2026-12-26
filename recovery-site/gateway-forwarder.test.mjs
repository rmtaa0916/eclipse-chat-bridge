import test from "node:test";
import assert from "node:assert/strict";
import {forwardEclipseTool} from "./gateway-forwarder.mjs";
const env={ECLIPSE_OWNER_ID:"fixture-owner",ECLIPSE_SITE_ID:"fixture-site",ECLIPSE_GATEWAY_ORIGIN:"https://fixture.example",
 ECLIPSE_GATEWAY_SECRET_HEX:"01".repeat(32),ECLIPSE_NATIVE_ROOT:"fixture-root",ECLIPSE_NATIVE_PREFIX:"project/src"};
const request={headers:new Headers({"oai-authenticated-user-id":"fixture-owner"})};
const args={id:"request_demo_01",root_alias:"fixture-root",relative:"project/src"};
const enc=new TextEncoder();
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,"0")).join("");
const key=await crypto.subtle.importKey("raw",new Uint8Array(32).fill(1),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
async function fixtureReply(url,opts){
 assert.equal(url,"https://fixture.example/instant-v3/v1");
 assert.equal(opts.redirect,"error");
 const frame=JSON.parse(opts.body),body=JSON.parse(frame.body_json);
 assert.equal(frame.mac,hex(await crypto.subtle.sign("HMAC",key,enc.encode("ECLIPSE_INSTANT_SITE_GATEWAY_V1\n"+frame.body_json))));
 const body_json=JSON.stringify({version:1,nonce:body.nonce,status:{id:body.request_id,state:"SUBMITTED",receipt_digest:null,receipt_json:null}});
 const mac=hex(await crypto.subtle.sign("HMAC",key,enc.encode("ECLIPSE_INSTANT_SITE_REPLY_V1\n"+body_json)));
 return new Response(JSON.stringify({body_json,mac}),{headers:{"Content-Type":"application/json"}});
}
test("owner tool authenticates exact wire and returns same-ID status",async()=>{
 const result=await forwardEclipseTool({request,env,tool:"eclipse_native_list",args,fetcher:fixtureReply,now:100});
 assert.equal(result.state,"SUBMITTED");assert.equal(result.id,args.id);
});
test("unauthorized owner and path traversal denied before fetch",async()=>{
 const forbidden={headers:new Headers({"oai-authenticated-user-id":"someone-else"})};
 const fail=()=>{throw Error("network must not run")};
 await assert.rejects(forwardEclipseTool({request:forbidden,env,tool:"eclipse_native_list",args,fetcher:fail}),/owner authorization/);
 await assert.rejects(forwardEclipseTool({request,env,tool:"eclipse_native_list",args:{...args,relative:"project/src/../secret"},fetcher:fail}),/outside/);
});
test("unknown delivery never retries automatically; status remains same ID",async()=>{
 let calls=0;const unavailable=()=>{calls++;throw Error("timeout")};
 await assert.rejects(forwardEclipseTool({request,env,tool:"eclipse_native_list",args,fetcher:unavailable}),/same request ID/);
 assert.equal(calls,1);
});
test("incorrect response authentication is never a success",async()=>{
 const bad=async()=>new Response(JSON.stringify({body_json:"{}",mac:"00".repeat(32)}));
 await assert.rejects(forwardEclipseTool({request,env,tool:"eclipse_status",args:{id:args.id},fetcher:bad}),/Unauthenticated/);
});
test("terminal status includes and verifies the exact retained receipt",async()=>{
 const terminal=async(url,opts)=>{
  const f=JSON.parse(JSON.parse(opts.body).body_json);
  const receipt_json=JSON.stringify({request_id:f.request_id,status:"completed",result:{entries:["fixture.txt"]}});
  const receipt_digest=hex(await crypto.subtle.digest("SHA-256",enc.encode(receipt_json)));
  const body_json=JSON.stringify({version:1,nonce:f.nonce,status:{id:f.request_id,state:"COMPLETE",receipt_digest,receipt_json}});
  const mac=hex(await crypto.subtle.sign("HMAC",key,enc.encode("ECLIPSE_INSTANT_SITE_REPLY_V1\n"+body_json)));
  return new Response(JSON.stringify({body_json,mac}));
 };
 const out=await forwardEclipseTool({request,env,tool:"eclipse_status",args:{id:args.id},fetcher:terminal});
 assert.equal(JSON.parse(out.receipt_json).result.entries[0],"fixture.txt");
});
