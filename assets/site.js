'use strict';
const groups=[
 {key:'software',name:'Software Development',items:[['Static Website',5999,4499],['Business Website',12999,9999],['E-commerce Website',24999,18999],['Mobile App Development',24999,19999],['Custom Software Development',34999,26999],['Billing & Inventory Software',14999,10999]]},
 {key:'ai',name:'AI & Automation',items:[['AI Chatbot Development',14999,10999],['WhatsApp Automation',7999,5999],['Business Process Automation',19999,14999],['AI Agent Development',29999,22999]]},
 {key:'education',name:'Education & Career',items:[['College Project Mentoring',3999,2999],['Online Courses',1999,1499],['Placement Training',2999,2199],['1 Month Professional Training',1999,1499],['3 Months Professional Training',4999,3499]]}
];
const fmt=n=>'₹'+n.toLocaleString('en-IN');
const list=document.querySelector('#price-list'), select=document.querySelector('#service'), tabs=[...document.querySelectorAll('.tab')];
function renderPrices(filter='all'){
 list.replaceChildren();
 groups.filter(g=>filter==='all'||g.key===filter).forEach(g=>{
 const section=document.createElement('section');section.className='price-group';const heading=document.createElement('h3');heading.textContent=g.name;section.append(heading);
 const cards=document.createElement('div');cards.className='price-cards';
 g.items.forEach(([name,original,offer])=>{const article=document.createElement('article');article.className='price-card';const title=document.createElement('h4');title.textContent=name;
 const label=document.createElement('span');label.className='from';label.textContent='Starting from';
 const price=document.createElement('div');price.className='price-value';const old=document.createElement('del');old.textContent=fmt(original);const current=document.createElement('strong');current.textContent=fmt(offer);price.append(old,current);
 const save=document.createElement('span');save.className='saving';save.textContent='Save '+fmt(original-offer);
 const button=document.createElement('button');button.className='price-button';button.type='button';button.textContent='Request quote';button.addEventListener('click',()=>choose(name));article.append(title,label,price,save,button);cards.append(article);});
 if(g.key==='education'){const article=document.createElement('article');article.className='price-card inquiry';const title=document.createElement('h4');title.textContent='Internships';const label=document.createElement('p');label.textContent='Enquire about available opportunities and eligibility.';const button=document.createElement('button');button.textContent='Enquire';button.className='price-button';button.addEventListener('click',()=>choose('Internships'));article.append(title,label,button);cards.append(article);}
 section.append(cards);list.append(section);
 });
 tabs.forEach(t=>{let active=t.dataset.filter===filter;t.classList.toggle('active',active);t.setAttribute('aria-pressed',String(active));});
}
function choose(name){select.value=name;resetEnquiry();document.querySelector('#contact').scrollIntoView({behavior:matchMedia('(prefers-reduced-motion: reduce)').matches?'auto':'smooth'});select.focus({preventScroll:true});}
groups.forEach(g=>{const optgroup=document.createElement('optgroup');optgroup.label=g.name;g.items.forEach(([name])=>{const option=document.createElement('option');option.value=name;option.textContent=name;optgroup.append(option)});if(g.key==='education'){const internship=document.createElement('option');internship.value=internship.textContent='Internships';optgroup.append(internship)}select.append(optgroup)});
tabs.forEach(t=>t.addEventListener('click',()=>renderPrices(t.dataset.filter)));
document.querySelectorAll('[data-category]').forEach(b=>b.addEventListener('click',()=>{renderPrices(b.dataset.category);document.querySelector('#pricing').scrollIntoView({behavior:matchMedia('(prefers-reduced-motion: reduce)').matches?'auto':'smooth'})}));
renderPrices();
const form=document.querySelector('#quote-form'),link=document.querySelector('#send-enquiry'),status=document.querySelector('#form-status');
function resetEnquiry(){link.hidden=true;link.removeAttribute('href');status.textContent='';}
form.addEventListener('input',resetEnquiry);form.addEventListener('change',resetEnquiry);
form.addEventListener('submit',e=>{e.preventDefault();const data=new FormData(form);let name=String(data.get('name')).trim(),service=String(data.get('service')),details=String(data.get('details')).trim();if(!name||!details){status.textContent='Please enter a name and project requirements.';return}const msg='Hello AL Technologies!\nName: '+name+'\nService: '+service+'\nRequirements: '+details+'\nI would like a consultation and quotation.';link.href='https://wa.me/916381366088?text='+encodeURIComponent(msg);status.textContent='Your enquiry is prepared. Open WhatsApp and review it before sending.';link.hidden=false;link.focus();});
const menu=document.querySelector('.menu'),nav=document.querySelector('#navlinks');
menu.addEventListener('click',()=>{const open=menu.getAttribute('aria-expanded')==='true';menu.setAttribute('aria-expanded',String(!open));nav.classList.toggle('open',!open);});
nav.querySelectorAll('a').forEach(a=>a.addEventListener('click',()=>{menu.setAttribute('aria-expanded','false');nav.classList.remove('open')}));
