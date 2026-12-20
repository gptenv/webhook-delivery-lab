import test from 'node:test';
import assert from 'node:assert/strict';
import {analyze,retrySchedule,fixture,pack} from './core.mjs';
import worker from './worker.mjs';
test('detect duplicate ids, collisions and sequence ordering',()=>{const r=analyze({events:[{id:'e1',type:'a',objectId:'o',sequence:3},{id:'e1',type:'b',objectId:'o',sequence:2},{id:'e2',type:'a',objectId:'o',sequence:1}]});assert.equal(r.duplicateGroups.length,1);assert.equal(r.idCollisions.length,1);assert.equal(r.orderReviews[0].kind,'out_of_order_sequence')});
test('avoid asserting timestamp order without sequences',()=>{const r=analyze({events:[{id:'1',type:'x',objectId:'o',createdAt:'2026-01-01'},{id:'2',type:'x',objectId:'o',createdAt:'2026-01-02'}]});assert.equal(r.orderReviews[0].kind,'ordering_unproven')});
test('bounded retry schedule and secret-key redaction',()=>{assert.deepEqual(retrySchedule({attempts:4,baseMs:100,maxMs:250}).map(x=>x.delayMs),[100,200,250,250]);assert.throws(()=>retrySchedule({attempts:100}));assert.equal(fixture({events:[{id:'e',payload:{api_key:'s',message:'Bearer abcdefghijklmnopqrst'}}]},0).event.payload.api_key,'[REDACTED]')});
test('download report and paid challenge',async()=>{const input={events:[{id:'e',type:'created'}]},r=await pack(input);assert.ok(r.zipBase64);const req=p=>new Request('https://example.org'+p,{method:'POST',body:JSON.stringify(input)});assert.equal((await worker.fetch(req('/v1/preview'))).status,200);const q=await worker.fetch(req('/v1/pack'));assert.equal(q.status,402);assert.equal((await q.json()).accepts[0].amount,'30000000')});
