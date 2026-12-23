'use strict'
const assert=require('node:assert/strict')
const model=require('../source/ui/investigation.js')
const at='2026-03-01T10:00:00+05:00'
const f={Source:'BAM',ID:'one',Action:'observed',Object:'same.exe',Class:'registry',Axis:'activity',Start:at,End:at}
const del={...f,Class:'evtx',Source:'Sysmon 23 · №4',Axis:'delete',ID:'two'}
const report={Sources:[{Name:'Security 4688',State:'unavailable'}],Evidence:[
 {Facts:[f]}, {Facts:[del]}, {Facts:[{...del,Class:'registry',Source:'Prefetch'}]},
 {Title:'Удалён same.exe',Kind:'review',TimeInferred:true},
 {Facts:[{...f,Class:'recycle',Axis:'delete',Source:'Корзина'}]},
 {Facts:[{...f,Axis:'reg-gap',End:'2026-03-01T09:00:00+05:00'}]}
]}
const v=model.read(report)
assert.deepEqual(v.items.map(x=>x.keyEvent.type),['activity','deletion','delete','context','recycled','reg-gap'])
assert.equal(v.items[0].events.length,1)
assert.equal(v.items[0].keyEvent.zone,'+05:00')
assert.equal(v.items[0].keyEvent.precision,'approximate')
assert.equal(v.items[0].start,undefined)
assert.equal(v.items[1].limits.length,1)
assert.equal(v.items[2].direct,false)
assert.equal(v.items[3].verdict,'insufficient')
assert.equal(v.items[4].deletion,undefined)
assert.equal(v.items[5].warnings.length,1)
assert.equal(v.order[0],3)
assert.equal(model.read({Runs:[{Record:4},{Record:4}],Evidence:[{Run:4}]}).items[0].linked,false)
console.log('PASS event projections, provenance, source gaps, contradictory times and ambiguous sessions')
const history=[{Source:'USN',Key:'C:/1',Record:'41',Type:'deletion',Object:'same.exe',At:at.replace('00+','00.980+')}]
const usn={...del,Class:'ntfs',Source:'USN'}
const chain=start=>model.read({Sources:[{Name:'Журнал USN · C:',State:'partial'}],Evidence:[
 {Rule:'contact-removed',History:history,Facts:[{...usn,Start:start,End:start}]}]}).items[0]
assert.equal(chain(at).events.length,1)
assert.equal(chain(at).events[0].summary,'Facts/0')
assert.equal(chain(at).events[0].limits.length,1)
const conflict=chain(at.replace('00+','01+'))
assert.equal(conflict.events.length,2)
assert.equal(conflict.warnings.length,1)
assert.equal(conflict.verdict,'insufficient')
console.log('PASS USN summary deduplication and conflicting records across seconds')
