const {test,before,after}=require('node:test');
const {readFileSync}=require('node:fs');
const {initializeTestEnvironment,assertSucceeds,assertFails}=require('@firebase/rules-unit-testing');
const {doc,getDoc,setDoc,updateDoc}=require('firebase/firestore');
let env;
function db(uid,role,email_verified=true){return env.authenticatedContext(uid,{role,email_verified}).firestore()}
before(async()=>{
 env=await initializeTestEnvironment({projectId:'demo-acadia-security',firestore:{rules:readFileSync('firestore.rules','utf8')}});
 await env.withSecurityRulesDisabled(async ctx=>{
   await setDoc(doc(ctx.firestore(),'alerts','example'),{status:'new',studentName:'Synthetic Student'});
   await setDoc(doc(ctx.firestore(),'staff','officer'),{name:'Synthetic Officer',role:'officer'});
 });
});
after(async()=>{if(env)await env.cleanup()});
test('only verified staff can access alerts, only expected fields mutable',async()=>{
 await assertFails(getDoc(doc(env.unauthenticatedContext().firestore(),'alerts','example')));
 await assertFails(getDoc(doc(db('student','student'),'alerts','example')));
 await assertFails(getDoc(doc(db('unverified','officer',false),'alerts','example')));
 await assertSucceeds(getDoc(doc(db('officer','officer'),'alerts','example')));
 await assertSucceeds(updateDoc(doc(db('officer','officer'),'alerts','example'),{status:'resolved'}));
 await assertFails(updateDoc(doc(db('officer','officer'),'alerts','example'),{studentName:'Other'}));
});
test('staff enrollment and broadcasts require verified administrator claim',async()=>{
 await assertFails(updateDoc(doc(db('officer','officer'),'staff','officer'),{role:'admin'}));
 await assertFails(setDoc(doc(db('officer','officer'),'broadcasts','synthetic'),{title:'Example'}));
 await assertSucceeds(setDoc(doc(db('admin','admin'),'broadcasts','synthetic'),{title:'Example'}));
 await assertFails(getDoc(doc(db('admin','admin'),'unknown','synthetic')));
});
