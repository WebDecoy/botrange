// Synthetic response-contract fixture, not the real FCaptcha detector.
import http from 'node:http';
const page = allow => `<!doctype html><html><head><link rel="icon" href="data:,"></head><body><input id="email"><button id="verify">Verify</button><script>document.getElementById('verify').onclick=async()=>{await fetch('/challenge');const r=await fetch('/api/verify',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({allow:${allow}})});document.body.dataset.result=(await r.json()).success}</script></body></html>`;
http.createServer(async(req,res)=>{
 if(req.url==='/state'){res.setHeader('X-Test-State','clean');res.end('{}');return}
 if(req.url==='/reset'){res.end('{}');return}
 if(req.url==='/api/verify'){
  let data='';for await(const part of req)data+=part;
  const allow=JSON.parse(data).allow===true;
  res.setHeader('Content-Type','application/json');res.end(JSON.stringify({success:allow,token:allow?'fixture-secret-token':'',score:allow?0.1:0.9,experimental:{wouldBlock:!allow}}));return;
 }
 if(req.url==='/challenge'){res.setHeader('Content-Type','application/json');res.end('{"challenge":"fixture-only"}');return}
 res.setHeader('Content-Type','text/html');res.end(page(req.url==='/demo-allow'));
}).listen(8080,'0.0.0.0');
