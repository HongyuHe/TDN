async page => {
  const errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  const data=await page.locator('#report-data').textContent().then(JSON.parse);
  const checks=[];
  const inspect=async(name)=>{
    const result=await page.evaluate(()=>{
      const sources=JSON.parse(document.getElementById('arch-sources').textContent);
      const badLinks=[...document.querySelectorAll('a[data-src]')].flatMap(a=>{
        const s=sources[a.dataset.src];
        const expected=s&&`vscode://file${ROOT}/${s.file}:${s.start}:1`;
        return a.getAttribute('href')!==expected?[a.dataset.src]:[];
      });
      const nonBlackText=[...document.querySelectorAll('body *')].filter(el=>{
        if(!el.getBoundingClientRect().width||['SCRIPT','STYLE','TITLE'].includes(el.tagName))return false;
        const ownText=[...el.childNodes].some(n=>n.nodeType===Node.TEXT_NODE&&n.textContent.trim());
        if(!ownText)return false;
        const style=getComputedStyle(el);
        return (el.namespaceURI==='http://www.w3.org/2000/svg'?style.fill:style.color)!=='rgb(0, 0, 0)';
      }).map(el=>el.textContent.trim().slice(0,80));
      const textOverflow=[];
      for(const g of document.querySelectorAll('#stage .node, #state-graphic .field')){
        if(!g.getBoundingClientRect().width)continue;
        const r=g.querySelector('rect').getBBox();
        for(const t of g.querySelectorAll('text')){
          const b=t.getBBox();
          if(b.x<r.x+4||b.x+b.width>r.x+r.width-4||b.y<r.y||b.y+b.height>r.y+r.height){textOverflow.push(t.textContent);}
        }
      }
      const graph=document.querySelector('#stage svg');
      const vb=graph.viewBox.baseVal;
      const outside=[...graph.querySelectorAll('text')].filter(t=>{const b=t.getBBox();return b.x<0||b.y<0||b.x+b.width>vb.width+1||b.y+b.height>vb.height+1}).map(t=>t.textContent);
      const nodeRects=[...graph.querySelectorAll('.node > rect.main-box')].map(n=>({id:n.parentNode.id,b:n.getBBox()}));
      const collisions=[];
      for(const label of graph.querySelectorAll('.edge .label-bg')){
        const a=label.getBBox();
        for(const {id,b} of nodeRects){
          const overlapX=Math.min(a.x+a.width,b.x+b.width)-Math.max(a.x,b.x);
          const overlapY=Math.min(a.y+a.height,b.y+b.height)-Math.max(a.y,b.y);
          if(overlapX>2&&overlapY>2)collisions.push(`${label.parentNode.id} / ${id}`);
        }
      }
      return {width:innerWidth,overflow:document.documentElement.scrollWidth>innerWidth+1,badLinks,nonBlackText,textOverflow,outside,collisions};
    });
    checks.push({name,...result});
  };
  await page.setViewportSize({width:1680,height:1100});
  await page.locator('#nav [data-group="overview"]').click();
  await inspect('map-overview');
  let transitions=0,fields=0;
  for(const e of data.maps.overview.edges){await page.locator(`#stage [data-edge="${e.id}"] .label-bg`).click();transitions++;}
  for(const g of data.groups){
    await page.locator(`#nav [data-group="${g.id}"]`).click();
    if(data.maps[g.id]){
      await page.locator('#tabs [data-system=""]').click();
      await inspect('map-'+g.id);
      for(const e of data.maps[g.id].edges){await page.locator(`#stage [data-edge="${e.id}"] .label-bg`).click();transitions++;}
    }
    for(const s of Object.values(data.systems).filter(s=>s.group===g.id)){
      if(await page.locator(`#tabs [data-system="${s.id}"]`).isVisible())await page.locator(`#tabs [data-system="${s.id}"]`).click();
      const facets=s.facets||[null];
      for(const f of facets){
        if(f)await page.locator(`#facets [data-facet="${f.id}"]`).click();
        await inspect(s.id+(f?'/'+f.id:''));
        for(const e of (f||s).edges){
          const rule=page.locator(`#rule-tabs [data-rule="${e.id}"]`);
          if(await rule.isVisible())await rule.click();
          else await page.locator(`#stage [data-edge="${e.id}"] .label-bg`).click();
          const actual=await page.locator('#inspector a[data-src]').first().getAttribute('data-src');
          if(actual!==e.source)throw new Error(`${s.id} / ${e.id}: incorrect source ${actual}`);
          transitions++;
          await inspect(s.id+'/'+(f?f.id+'/':'')+e.id);
        }
      }
      const first=page.locator('#state-graphic .field').first();
      await first.focus();
      await first.press('Enter');
      if(!await page.locator('#origin-status').textContent().then(t=>t.includes('State source:')))throw new Error('State origin missing: '+s.id);
      fields++;
    }
  }
  for(const width of [1180,1520]){
    await page.setViewportSize({width,height:1050});
    for(const id of ['tunnel','standard','overlay','distributed','bytes','replypath','scheduler']){
      const s=data.systems[id];
      await page.locator(`#nav [data-group="${s.group}"]`).click();
      if(await page.locator(`#tabs [data-system="${id}"]`).isVisible())await page.locator(`#tabs [data-system="${id}"]`).click();
      await page.locator('#state-graphic svg').waitFor();
      await inspect(id+'@'+width);
    }
  }
  await page.setViewportSize({width:1680,height:1100});
  await page.locator('#nav [data-group="overview"]').click();
  const bad=checks.filter(r=>r.overflow||r.badLinks.length||r.nonBlackText.length||r.textOverflow.length||r.outside.length||r.collisions.length);
  return {systems:Object.keys(data.systems).length,relationshipMaps:Object.keys(data.maps).length,transitions,fieldInteractions:fields,checks:checks.length,errors,issues:bad};
}
