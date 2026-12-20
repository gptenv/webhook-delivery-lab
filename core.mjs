import {zipSync,strToU8} from 'fflate';
import {bytesToBase64,decodeLoafVisualShards} from './binary-formats.mjs';
import {buildVerifiedMediaCapsule} from './media-capsule.mjs';
const secretName=/(?:authorization|cookie|password|passwd|secret|token|api.?key|credential|signature)/i;
export function retrySchedule(input={}){
 const attempts=input.attempts??6,baseMs=input.baseMs??1000,maxMs=input.maxMs??3600000;
 if(!Number.isInteger(attempts)||attempts<1||attempts>20||!Number.isFinite(baseMs)||baseMs<0||!Number.isFinite(maxMs)||maxMs<baseMs)throw Error('Invalid retry policy');
 return Array.from({length:attempts},(_,i)=>({attempt:i+1,delayMs:Math.min(maxMs,baseMs*2**i)}));
}
function safe(value,depth=0){
 if(depth>12)return '[DEPTH LIMIT]';
 if(Array.isArray(value))return value.slice(0,500).map(v=>safe(v,depth+1));
 if(value&&typeof value==='object'){
  const out={};for(const [k,v] of Object.entries(value).slice(0,500))out[k]=secretName.test(k)?'[REDACTED]':safe(v,depth+1);return out;
 }
 if(typeof value==='string')return value.replace(/\bBearer\s+[A-Za-z0-9._~+/-]{8,}/gi,'Bearer [REDACTED]').replace(/\b(?:sk|ghp|github_pat|xox[baprs])-[-_A-Za-z0-9]{12,}\b/g,'[REDACTED]');
 return value;
}
export function analyze(input,limit=500){
 if(!Array.isArray(input?.events)||!input.events.length||input.events.length>limit)throw Error('Provide 1 to '+limit+' events');
 const events=input.events,issues=[],counts=new Map(),ids=new Map(),byObject=new Map(),normalized=[];
 for(let i=0;i<events.length;i++){
  const e=events[i];if(!e||typeof e!=='object'||Array.isArray(e))throw Error('Each event must be an object');
  const id=e.eventId??e.id;if(typeof id!=='string'||!id||id.length>300)throw Error('Each event needs a bounded eventId or id');
  const type=e.type??e.eventType;if(typeof type!=='string'||!type||type.length>300)throw Error('Each event needs a bounded type');
  let timestamp=null;if(e.createdAt!==undefined){timestamp=Date.parse(e.createdAt);if(!Number.isFinite(timestamp))throw Error('createdAt must be a parseable timestamp')}
  const seq=e.sequence;if(seq!==undefined&&(!Number.isSafeInteger(seq)||seq<0))throw Error('sequence must be a non-negative integer');
  const objectId=e.objectId??e.data?.object?.id??null;
  const item={index:i,id,type,createdAt:timestamp===null?null:new Date(timestamp).toISOString(),sequence:seq??null,objectId,deliveryId:typeof e.deliveryId==='string'?e.deliveryId:null};
  const fp=JSON.stringify([id,type,timestamp,objectId,seq??null]);
  if(!counts.has(id))counts.set(id,[]);counts.get(id).push(i);
  if(ids.has(id)&&ids.get(id)!==fp)issues.push({type:'event_id_collision',id,indices:[ids.get(id+'@index'),i]});
  else if(!ids.has(id)){ids.set(id,fp);ids.set(id+'@index',i)}
  if(objectId!==null){const key=String(objectId);if(!byObject.has(key))byObject.set(key,[]);byObject.get(key).push(item)}
  normalized.push(item);
 }
 for(const [id,indices] of counts)if(indices.length>1)issues.push({type:'duplicate_event_id',id,indices});
 const orderReviews=[];
 for(const [objectId,items] of byObject){
  if(items.length<2)continue;
  if(items.every(x=>x.sequence!==null)){
   const sorted=[...items].sort((a,b)=>a.sequence-b.sequence);
   if(sorted.some((x,i)=>i&&x.sequence===sorted[i-1].sequence))orderReviews.push({objectId,kind:'duplicate_sequence',events:items.map(x=>x.id)});
   else if(items.some((x,i)=>i&&x.sequence<items[i-1].sequence))orderReviews.push({objectId,kind:'out_of_order_sequence',events:items.map(x=>x.id),sorted:sorted.map(x=>x.id)});
  }else orderReviews.push({objectId,kind:'ordering_unproven',events:items.map(x=>x.id),note:'Timestamps do not establish provider ordering guarantees.'});
 }
 return {schema:'webhook-delivery-review-v1',events:normalized,duplicateGroups:[...counts].filter(([,x])=>x.length>1).map(([id,indices])=>({id,indices})),idCollisions:issues.filter(x=>x.type==='event_id_collision'),orderReviews,retryPolicy:retrySchedule(input.retryPolicy),issues,gate:issues.length||orderReviews.length?'review':'pass'};
}
export function fixture(input,index){
 if(!Array.isArray(input?.events)||!Number.isInteger(index)||index<0||index>=input.events.length)throw Error('Select a valid event index');
 return {eventIndex:index,event:safe(input.events[index]),reviewed:'Sensitive-key redaction applied. Inspect fixture before use.'};
}
export async function pack(input,paid=false){
 const report=analyze(input,paid?500:10),rows=[['id','type','createdAt','sequence','objectId','deliveryId'],...report.events.map(e=>[e.id,e.type,e.createdAt,e.sequence,e.objectId,e.deliveryId])];
 const files={'report.json':strToU8(JSON.stringify(report,null,2)),'events.csv':strToU8(rows.map(r=>r.map(csv).join(',')).join('\r\n')),'retry-schedule.csv':strToU8(['attempt,delayMs',...report.retryPolicy.map(x=>x.attempt+','+x.delayMs)].join('\r\n'))};
 if(input.includeFixtures===true)files['redacted-fixtures.json']=strToU8(JSON.stringify(input.events.map((_,i)=>fixture(input,i)),null,2));
 return {report,zipBase64:bytesToBase64(zipSync(files))};
}
const csv=v=>'"'+String(v??'').replace(/^[\s]*[=+@-]/,m=>"'"+m).replace(/"/g,'""')+'"';
export async function exportEvidence(input){
 const report=analyze(input,10);
 return buildVerifiedMediaCapsule({title:'Webhook delivery review',format:input.format||'pngspeak',files:[{path:'report.json',dataBase64:bytesToBase64(strToU8(JSON.stringify(report)))}]});
}
export async function verifyCarrier(input){return decodeLoafVisualShards((input.shards||[]).map(dataBase64=>({dataBase64})),input.format)}
