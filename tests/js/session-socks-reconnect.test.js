const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const SessionReconnectPlan = require('../../static/js/session-reconnect-plan.js');

function setup(proxies, persistent) {
    const sent = [];
    const context = {document:{body:{dataset:{}}}, window:{
        WebSSHConfirm:{ask:async()=>true},
        socket:{emit:(event,payload)=>sent.push({event,payload})},
        showNotification() {}, SessionReconnectPlan,
        ProfileManager:{keysLoaded:true, keys:[{id:'key', usable:true}]},
        SocksProxyManager:{loaded:proxies.loaded !== false, getById:id=>proxies[id] || null},
    }, setTimeout:fn=>fn()};
    vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../../static/js/session-manager.js'),'utf8')+'\nglobalThis.manager = SessionManager;', context);
    const manager=context.manager;
    manager.getDisplayLabel=()=> 'test';
    manager.closeSession=()=> {};
    manager.removeSessionUI=()=> {};
    manager.sessions.test={host:'private.example',port:22,username:'test',keyId:'key',authType:'key',
        viaSocks:true,socksProxyId:'proxy',connected:true,useTmux:true,tmuxSessionName:'test',isPersistentCandidate:persistent};
    return {manager,sent};
}

for (const persistent of [false,true]) {
    test(`SOCKS reconnect preserves route and tmux (persistent=${persistent})`,async()=>{
        const {manager,sent}=setup({proxy:{id:'proxy',auth_type:'none'}},persistent);
        await manager.requestReconnect('test');
        assert.equal(sent.length,1);
        assert.equal(sent[0].payload.socks_proxy.socks_proxy_id,'proxy');
        assert.equal(sent[0].payload.use_tmux,true);
        assert.equal(sent[0].payload.proxy_jump,undefined);
    });
    for (const [name, proxies] of [['deleted', {}], ['not loaded', {loaded:false, proxy:{id:'proxy',auth_type:'none'}}],
        ['password', {proxy:{id:'proxy',auth_type:'password'}}]]) {
        test(`${name} SOCKS proxy reconnect cannot remove the session or dial directly (persistent=${persistent})`,async()=>{
            const {manager,sent}=setup(proxies,persistent);
            let form=false;
            manager.prefillConnectionForm=(_id,force)=>{form=force;};
            manager.closeSession=manager.removeSessionUI=()=>assert.fail('removed before resolving route');
            await manager.requestReconnect('test');
            assert.equal(form,true);
            assert.equal(sent.length,0);
        });
    }
}
