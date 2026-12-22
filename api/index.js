const crypto=require('crypto');
const SB=(process.env.SUPABASE_URL||'').trim().replace(/\/+$/,''),KEY=(process.env.SUPABASE_KEY||'').trim();
const sb=(u,o={})=>fetch(SB+'/storage/v1/'+u,{...o,headers:{apikey:KEY,...(KEY.startsWith('sb_')?{}:{Authorization:'Bearer '+KEY}),...o.headers}});
const json=(u,v)=>sb(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(v)});
let siap;
const bucket=()=>siap||(siap=json('bucket',{id:'sahabat',name:'sahabat',public:false}).then(async r=>{if(!r.ok&&!/exist|duplicate/i.test(await r.text()))throw new Error('Supabase menolak: '+r.status)}).catch(e=>{siap=null;throw e}));
// satu data = satu file, supaya absen bersamaan tidak saling menimpa
async function tulis(p,isi){const r=await sb('object/sahabat/'+p,{method:'POST',body:isi,headers:{'x-upsert':'true','Content-Type':'application/octet-stream'}});if(!r.ok)throw new Error('Gagal menyimpan: '+r.status)}
async function ambil(p){const r=await sb('object/sahabat/'+p+'?t='+Date.now());if(r.ok)return Buffer.from(await r.arrayBuffer());const t=await r.text();if(/Object not found/i.test(t))return null;throw new Error('Gagal membaca: '+r.status)}
const baca=async p=>{const b=await ambil(p);return b&&JSON.parse(b)},set=(p,v)=>tulis(p,JSON.stringify(v));
async function semua(c){
  const r=await json('object/list/sahabat',{prefix:'v/'+c,limit:1000});if(!r.ok)throw new Error('Gagal membaca daftar');
  const isi=await Promise.all((await r.json()).map(async f=>[f.name.replace(/\.json$/,''),await baca(`v/${c}/${f.name}`)]));
  return Object.fromEntries(isi.filter(x=>x[1]));
}
const acak=()=>crypto.randomBytes(24).toString('hex');
const hash=(p,s)=>crypto.scryptSync(p,s,32).toString('hex');
const send=(res,code,v,h={})=>{res.writeHead(code,{'Content-Type':'application/json',...h});res.end(JSON.stringify(v))};
async function body(req,max){
  let b=req.body;
  if(b===undefined){const a=[];for await(const c of req)a.push(c);b=Buffer.concat(a)}
  else if(!Buffer.isBuffer(b))b=Buffer.from(typeof b==='string'?b:JSON.stringify(b));
  if(b.length>max)throw new Error('besar');return b;
}
module.exports=async(req,res)=>{try{
  if(!SB||!KEY)return send(res,500,{error:'SUPABASE_URL / SUPABASE_KEY belum diisi.'});
  await bucket();
  const url='/'+(new URL(req.url,'http://x').searchParams.get('r')||''),m=req.method;
  if(m==='POST'&&(url==='/api/daftar'||url==='/api/masuk')){
    const b=JSON.parse(await body(req,1e4)),no=String(b.nomor||'').trim(),pw=String(b.password||'');
    if(!/^[A-Za-z0-9.-]{3,30}$/.test(no)||pw.length<6)return send(res,400,{error:'NIM/NIDN minimal 3 karakter, password minimal 6.'});
    const uid='u'+no.replace(/\./g,'_');let a=await baca(`akun/${uid}.json`);
    if(url==='/api/daftar'){
      if(a)return send(res,400,{error:'NIM/NIDN sudah terdaftar.'});
      const role=b.role==='dosen'?'dosen':'mhs',nama=String(b.nama||'').trim().slice(0,80);
      if(!nama)return send(res,400,{error:'Isi nama lengkap.'});
      if(role==='dosen'&&(!process.env.KODE_DOSEN||b.kode!==process.env.KODE_DOSEN))return send(res,403,{error:'Kode dosen salah.'});
      const salt=acak();await set(`v/users/${uid}.json`,{nama,nomor:no,role,kelas:[]});await set(`akun/${uid}.json`,{salt,hash:hash(pw,salt)});
    }else if(!a||hash(pw,a.salt)!==a.hash)return send(res,401,{error:'NIM/NIDN atau password salah.'});
    const t=acak();await set(`token/${t}.json`,{uid,exp:Date.now()+6048e5});
    return send(res,200,{},{'Set-Cookie':`t=${t}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800`});
  }
  const t=(req.headers.cookie||'').match(/(?:^|; )t=([a-f0-9]+)/)?.[1],s=t&&await baca(`token/${t}.json`);
  if(!s||s.exp<Date.now())return send(res,401,{error:'Belum login.'});
  const uid=s.uid;
  if(url==='/api/me')return send(res,200,{uid});
  if(url==='/api/keluar'&&m==='POST'){await sb('object/sahabat/token/'+t+'.json',{method:'DELETE'});return send(res,200,{})}
  const dosen=async()=>(await baca(`v/users/${uid}.json`)).role==='dosen';
  let x=url.match(/^\/api\/data\/(users|tasks|sessions|att|sub)(?:\/([\w-]+))?$/);
  if(x){const[,c,id]=x,pribadi=c==='att'||c==='sub';
    if(m==='GET'){
      if(pribadi&&!await dosen()){const v=await baca(`v/${c}/${uid}.json`);return send(res,200,v?{[uid]:v}:{})}
      return send(res,200,await semua(c));
    }
    if(m==='PUT'&&id){
      if(pribadi||c==='users'?id!==uid:!await dosen())return send(res,403,{error:'Tidak diizinkan.'});
      let v=JSON.parse(await body(req,1e5));
      if(c==='users'){const u=await baca(`v/users/${uid}.json`);v={...u,kelas:Array.isArray(v.kelas)?v.kelas:[]}}
      await set(`v/${c}/${id}.json`,v);return send(res,200,{});
    }
  }
  if(url==='/api/upload'&&m==='POST'){
    const ext=String(req.headers['x-ext']||'').toLowerCase().replace(/[^a-z0-9]/g,'').slice(0,5)||'bin',nama=acak()+'.'+ext;
    await tulis('files/'+nama,await body(req,4*1024*1024));return send(res,200,{url:'/files/'+nama});
  }
  x=url.match(/^\/files\/([a-f0-9]+\.[a-z0-9]+)$/);
  const isi=x&&await ambil('files/'+x[1]);
  if(isi){res.writeHead(200,{'Content-Type':'application/octet-stream','Content-Disposition':'attachment; filename="'+x[1].slice(-12)+'"','X-Content-Type-Options':'nosniff'});return res.end(isi)}
  send(res,404,{error:'Tidak ditemukan.'});
}catch(e){console.error(e.message);send(res,400,{error:'Permintaan gagal.'})}};
