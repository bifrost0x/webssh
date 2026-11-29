const {test}=require('node:test');const assert=require('node:assert/strict');const catalog=require('../../static/js/automation-templates.js');
const {localeTable}=require('./i18n-locales.js');const table=localeTable();
test('workflow examples provide translated metadata in every language and independent drafts',()=>{
 const list=catalog.list();assert.equal(list.length,23);assert.equal(new Set(list.map(t=>t.id)).size,list.length);
 for(const item of list){
  const draft=catalog.create(item.id);assert.ok(draft.steps.length>0&&draft.steps.length<=20);
  assert.equal(item.stepCount,draft.steps.length);
  assert.equal(draft.steps[0].name,'Check prerequisites');
  assert.equal(draft.steps[0].sudo,false);
  assert.match(draft.steps[0].command,/Required command is missing/);
  assert.ok(!draft.steps[0].command.includes('undefined'));
  for(const [language,values] of Object.entries(table))for(const field of ['title','requires'])assert.ok(values[`automation.template.${item.id}.${field}`]?.trim(),`${language}: ${item.id} ${field}`);
  for(const step of draft.steps){assert.ok(step.name);assert.ok(step.command);assert.ok(step.timeout>=1&&step.timeout<=300);if(step.sudo)assert.equal(draft.writes,true);}
  const original=draft.steps[0].command;draft.steps[0].command='changed';assert.equal(catalog.create(item.id).steps[0].command,original);
  assert.equal(draft.id,item.id);
 }
 assert.equal(catalog.create('missing'),null);
});
test('built-in template step names are translated in every language when a template is opened',()=>{
 const controller=require('node:fs').readFileSync(require('node:path').join(__dirname,'../../static/js/automation.js'),'utf8');
 assert.match(controller,/templateStep\./);
 assert.doesNotMatch(controller,/AutomationTemplates\?\.create\((?!id\))/);
 const slug=name=>name.replace(/[^A-Za-z0-9]+(.)?/g,(_,next)=>next?next.toUpperCase():'').replace(/^./,first=>first.toLowerCase());
 for(const item of catalog.list())for(const step of catalog.create(item.id).steps){
  const key=`automation.templateStep.${slug(step.name)}`;
  assert.equal(table.en[key],step.name,key);
  for(const [language,values] of Object.entries(table))assert.ok(values[key]?.trim(),`${language}: ${key}`);
 }
 assert.equal(table.de['automation.templateStep.checkPrerequisites'],'Voraussetzungen prüfen');
});
