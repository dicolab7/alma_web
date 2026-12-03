import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import staticFiles from '@fastify/static';
import argon2 from 'argon2';
import { randomBytes, randomUUID, createHash, timingSafeEqual } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import { config } from './config.js';
import { pool, transaction } from './db.js';
import { issueSession, requireAdmin, requireUser, issueMobileToken, mobileCustomer } from './auth.js';
import { createAsaasPayment, ensureAsaasCustomer } from './asaas.js';

const app = Fastify({logger:true});
await app.register(cookie); await app.register(helmet,{contentSecurityPolicy:false}); await app.register(rateLimit,{max:120,timeWindow:'1 minute'});
await app.register(staticFiles,{root:join(dirname(fileURLToPath(import.meta.url)),'../public')});
const parse = (schema, value) => schema.parse(value);
const hashKey = (key) => createHash('sha256').update(key).digest('hex');
app.setErrorHandler((error, _request, reply) => {
  if (error instanceof z.ZodError) return reply.code(400).send({error:'Dados inválidos.',details:z.flattenError(error)});
  app.log.error(error); return reply.code(error.statusCode ?? 500).send({error:error.statusCode ? error.message : 'Erro interno.'});
});

app.get('/health', async()=>({ok:true}));
app.post('/api/auth/register',{config:{rateLimit:{max:10,timeWindow:'1 hour'}}},async(req,reply)=>{
  const body=parse(z.object({name:z.string().min(2).max(120),email:z.email(),password:z.string().min(10),document:z.string().min(11).max(18),phone:z.string().max(20).optional(),acceptTerms:z.literal(true),acceptPrivacy:z.literal(true)}),req.body);
  const hash=await argon2.hash(body.password);
  try { const {rows:[u]}=await pool.query(`INSERT INTO users(name,email,password_hash,document,phone,accepted_terms_at,accepted_privacy_at) VALUES($1,lower($2),$3,$4,$5,now(),now()) RETURNING id,role,email,name`,[body.name,body.email,hash,body.document.replace(/\D/g,''),body.phone]); await issueSession(reply,u); return {user:u}; }
  catch(e){if(e.code==='23505')return reply.code(409).send({error:'E-mail ou documento já cadastrado.'});throw e;}
});
app.post('/api/auth/login',{config:{rateLimit:{max:10,timeWindow:'15 minutes'}}},async(req,reply)=>{
  const body=parse(z.object({email:z.email(),password:z.string().min(1)}),req.body); const {rows:[u]}=await pool.query('SELECT id,role,email,name,password_hash,active FROM users WHERE email=lower($1)',[body.email]);
  if(!u||!u.active||!(await argon2.verify(u.password_hash,body.password))){await pool.query(`INSERT INTO auth_events(email,success,ip_address,user_agent,failure_reason) VALUES(lower($1),false,$2,$3,'Credenciais inválidas')`,[body.email,req.ip,req.headers['user-agent']]);return reply.code(401).send({error:'E-mail ou senha inválidos.'});}
  await pool.query(`INSERT INTO auth_events(email,success,ip_address,user_agent) VALUES($1,true,$2,$3)`,[u.email,req.ip,req.headers['user-agent']]);
  await issueSession(reply,u); return {user:{id:u.id,role:u.role,email:u.email,name:u.name}};
});
app.post('/api/auth/logout',async(_req,reply)=>{reply.clearCookie('alma_session',{path:'/'});return {ok:true};});
app.get('/api/me',{preHandler:requireUser},async(req)=>{const {rows:[u]}=await pool.query(`SELECT u.id,u.name,u.email,u.role,u.document,u.phone,u.company_name,u.state_registration,u.postal_code,u.street,u.address_number,u.complement,u.neighborhood,u.city,u.state,b.balance_meters FROM users u JOIN customer_balances b ON b.user_id=u.id WHERE u.id=$1`,[req.user.id]);return {user:u};});
app.patch('/api/me',{preHandler:requireUser},async(req)=>{const b=parse(z.object({name:z.string().min(2).max(120),phone:z.string().max(20).optional().nullable(),companyName:z.string().max(160).optional().nullable(),stateRegistration:z.string().max(30).optional().nullable(),postalCode:z.string().max(12).optional().nullable(),street:z.string().max(180).optional().nullable(),addressNumber:z.string().max(20).optional().nullable(),complement:z.string().max(100).optional().nullable(),neighborhood:z.string().max(100).optional().nullable(),city:z.string().max(100).optional().nullable(),state:z.string().max(2).optional().nullable()}),req.body);const {rows:[u]}=await pool.query(`UPDATE users SET name=$1,phone=$2,company_name=$3,state_registration=$4,postal_code=$5,street=$6,address_number=$7,complement=$8,neighborhood=$9,city=$10,state=upper($11),updated_at=now() WHERE id=$12 RETURNING id,name,email,phone,company_name,state_registration,postal_code,street,address_number,complement,neighborhood,city,state`,[b.name,b.phone||null,b.companyName||null,b.stateRegistration||null,b.postalCode||null,b.street||null,b.addressNumber||null,b.complement||null,b.neighborhood||null,b.city||null,b.state||null,req.user.id]);return {user:u};});
app.post('/api/me/password',{preHandler:requireUser},async(req,reply)=>{const b=parse(z.object({currentPassword:z.string().min(1),newPassword:z.string().min(10)}),req.body);const {rows:[u]}=await pool.query(`SELECT password_hash FROM users WHERE id=$1`,[req.user.id]);if(!u||!(await argon2.verify(u.password_hash,b.currentPassword)))return reply.code(400).send({error:'Senha atual incorreta.'});await pool.query(`UPDATE users SET password_hash=$1,updated_at=now() WHERE id=$2`,[await argon2.hash(b.newPassword),req.user.id]);return {ok:true};});
app.get('/api/me/machines',{preHandler:requireUser},async(req)=>{const {rows}=await pool.query(`SELECT id,external_id,name,active,last_seen_at FROM machines WHERE customer_id=$1 ORDER BY created_at DESC`,[req.user.id]);return {machines:rows};});
async function productionAccess(customerId, machineId, reply) {
  reply.header('cache-control', 'no-store');
  const { rows: [customer] } = await pool.query(`SELECT u.name, b.balance_meters FROM users u
    JOIN customer_balances b ON b.user_id=u.id WHERE u.id=$1 AND u.active AND u.role='customer'`, [customerId]);
  if (!customer) return reply.code(403).send({ error: 'Acesso exclusivo para clientes ativos.' });
  const { rows: machines } = await pool.query(`SELECT id, name FROM machines
    WHERE customer_id=$1 AND active AND ($2::uuid IS NULL OR id=$2) ORDER BY name, id`, [customerId, machineId ?? null]);
  if (machineId && !machines.length) return reply.code(403).send({ error: 'Máquina indisponível para este cliente.' });
  return { customer: { name: customer.name, balanceMeters: Number(customer.balance_meters), balanceScope: 'customer' }, machines };
}
app.get('/api/me/production-access', { preHandler: requireUser }, (req, reply) => productionAccess(req.user.id, null, reply));
app.post('/api/me/mobile-token', { preHandler: requireUser }, async (req, reply) => {
  reply.header('cache-control', 'no-store');
  if (req.user.role !== 'customer') return reply.code(403).send({ error: 'Acesso exclusivo para clientes.' });
  return { token: await issueMobileToken(req.user.id) };
});
app.get('/api/mobile/production-access/:machineId', async (req, reply) => {
  reply.header('cache-control', 'no-store');
  const id = await mobileCustomer(req.headers.authorization);
  if (!id) return reply.code(401).send({ error: 'Token móvel inválido ou expirado.' });
  return productionAccess(id, parse(z.uuid(), req.params.machineId), reply);
});
app.get('/api/ledger',{preHandler:requireUser},async(req)=>{const q=parse(z.object({page:z.coerce.number().int().min(1).default(1),limit:z.coerce.number().int().min(5).max(50).default(8)}),req.query);const offset=(q.page-1)*q.limit;const [{rows},{rows:[count]}]=await Promise.all([pool.query(`SELECT id,kind,meters,description,created_at FROM meter_ledger WHERE user_id=$1 ORDER BY created_at DESC LIMIT $2 OFFSET $3`,[req.user.id,q.limit,offset]),pool.query(`SELECT count(*)::int total FROM meter_ledger WHERE user_id=$1`,[req.user.id])]);const pages=Math.max(1,Math.ceil(count.total/q.limit));return {entries:rows,pagination:{page:q.page,limit:q.limit,total:count.total,pages,hasPrevious:q.page>1,hasNext:q.page<pages}};});
app.get('/api/purchases',{preHandler:requireUser},async(req)=>{const {rows}=await pool.query(`SELECT id,meters,amount_cents,status,billing_type,invoice_url,due_date,created_at FROM purchases WHERE user_id=$1 ORDER BY created_at DESC`,[req.user.id]);return {purchases:rows};});
app.post('/api/purchases',{preHandler:requireUser},async(req,reply)=>{
  if(!config.ASAAS_API_KEY)return reply.code(503).send({error:'Asaas ainda não configurado. Use créditos de teste pelo administrador.'});
  const body=parse(z.object({meters:z.coerce.number().min(10).max(100000),billingType:z.enum(['PIX','BOLETO','CREDIT_CARD'])}),req.body);
  const {rows:[u]}=await pool.query('SELECT * FROM users WHERE id=$1',[req.user.id]); if(!u.document)return reply.code(400).send({error:'Complete o CPF/CNPJ antes da compra.'});
  let customer=u.asaas_customer_id; if(!customer){const c=await ensureAsaasCustomer(u);customer=c.id;await pool.query('UPDATE users SET asaas_customer_id=$1 WHERE id=$2',[customer,u.id]);}
  const amount=Math.round(body.meters*config.PRICE_PER_METER_CENTS); const due=new Date(Date.now()+3*86400000).toISOString().slice(0,10);
  const {rows:[p]}=await pool.query(`INSERT INTO purchases(user_id,meters,amount_cents,billing_type,due_date) VALUES($1,$2,$3,$4,$5) RETURNING *`,[u.id,body.meters,amount,body.billingType,due]);
  try{const payment=await createAsaasPayment({customer,amountCents:amount,billingType:body.billingType,dueDate:due,purchaseId:p.id});await pool.query('UPDATE purchases SET asaas_payment_id=$1,invoice_url=$2 WHERE id=$3',[payment.id,payment.invoiceUrl,p.id]);return {purchase:{...p,asaas_payment_id:payment.id,invoice_url:payment.invoiceUrl}};}
  catch(e){await pool.query("UPDATE purchases SET status='cancelled' WHERE id=$1",[p.id]);throw e;}
});
app.post('/api/webhooks/asaas',async(req,reply)=>{
  if(config.ASAAS_WEBHOOK_TOKEN && req.headers['asaas-access-token']!==config.ASAAS_WEBHOOK_TOKEN)return reply.code(401).send({error:'Token inválido.'});
  const body=parse(z.object({id:z.string(),event:z.string(),payment:z.object({id:z.string(),externalReference:z.string().optional()}).passthrough()}).passthrough(),req.body);
  await transaction(async c=>{const inserted=await c.query(`INSERT INTO webhook_events(id,provider,event_type,payload) VALUES($1,'asaas',$2,$3) ON CONFLICT DO NOTHING RETURNING id`,[body.id,body.event,body]);if(!inserted.rowCount)return;
    const confirmed=['PAYMENT_CONFIRMED','PAYMENT_RECEIVED'].includes(body.event); if(!confirmed)return;
    const {rows:[p]}=await c.query(`UPDATE purchases SET status='confirmed',confirmed_at=COALESCE(confirmed_at,now()) WHERE asaas_payment_id=$1 AND status='pending' RETURNING *`,[body.payment.id]);
    if(p)await c.query(`INSERT INTO meter_ledger(user_id,kind,meters,purchase_id,idempotency_key,description) VALUES($1,'purchase',$2,$3,$4,'Compra de créditos')`,[p.user_id,p.meters,p.id,`asaas:${body.payment.id}`]);
  }); return {received:true};
});
app.post('/api/admin/machines',{preHandler:requireAdmin},async(req)=>{const b=parse(z.object({customerId:z.uuid().nullable().optional(),name:z.string().min(2),externalId:z.string().min(1)}),req.body);const key=randomBytes(32).toString('base64url');const {rows:[m]}=await pool.query(`INSERT INTO machines(customer_id,name,external_id,api_key_hash) VALUES($1,$2,$3,$4) RETURNING id,customer_id,name,external_id,active,created_at`,[b.customerId||null,b.name,b.externalId,hashKey(key)]);return {machine:m,apiKey:key};});
app.get('/api/admin/machines',{preHandler:requireAdmin},async()=>{const {rows}=await pool.query(`SELECT m.id,m.external_id,m.name,m.active,m.last_seen_at,m.created_at,m.customer_id,u.name customer_name,u.email customer_email FROM machines m LEFT JOIN users u ON u.id=m.customer_id ORDER BY m.created_at DESC`);return {machines:rows};});
app.patch('/api/admin/machines/:id/customer',{preHandler:requireAdmin},async(req,reply)=>{const b=parse(z.object({customerId:z.uuid()}),req.body);const {rows:[m]}=await pool.query(`UPDATE machines SET customer_id=$1 WHERE id=$2 RETURNING id,external_id,name,customer_id`,[b.customerId,req.params.id]);if(!m)return reply.code(404).send({error:'Máquina não encontrada.'});await pool.query(`INSERT INTO audit_logs(actor_id,action,entity_type,entity_id,metadata) VALUES($1,'machine.customer.assigned','machine',$2,$3)`,[req.user.id,m.id,{customerId:b.customerId}]);return {machine:m};});
app.get('/api/admin/overview',{preHandler:requireAdmin},async()=>{const {rows:[stats]}=await pool.query(`SELECT (SELECT count(*) FROM users WHERE role='customer') customers,(SELECT count(*) FROM machines WHERE active) machines,(SELECT COALESCE(sum(amount_cents),0) FROM purchases WHERE status='confirmed') revenue_cents,(SELECT COALESCE(sum(meters),0) FROM meter_ledger WHERE kind='consumption') consumed_meters`);return {stats};});
app.get('/api/admin/observability',{preHandler:requireAdmin},async()=>{const {rows:[ops]}=await pool.query(`SELECT pg_size_pretty(pg_database_size(current_database())) database_size,(SELECT count(*) FROM machines WHERE active AND last_seen_at>now()-interval '2 minutes') machines_online,(SELECT count(*) FROM machines WHERE active AND (last_seen_at IS NULL OR last_seen_at<=now()-interval '2 minutes')) machines_offline,(SELECT count(*) FROM purchases WHERE status='pending') pending_payments,(SELECT count(*) FROM webhook_events WHERE processed_at>now()-interval '24 hours') webhooks_24h,(SELECT count(*) FROM audit_logs WHERE created_at>now()-interval '24 hours') actions_24h`);return {ops,server:{uptimeSeconds:Math.floor(process.uptime()),node:process.version,memoryMb:Math.round(process.memoryUsage().rss/1024/1024),checkedAt:new Date().toISOString()}};});
app.get('/api/admin/events',{preHandler:requireAdmin},async()=>{const [auth,credits,errors]=await Promise.all([pool.query(`SELECT email,success,ip_address,failure_reason,created_at FROM auth_events ORDER BY created_at DESC LIMIT 50`),pool.query(`SELECT l.meters,l.kind,l.description,l.created_at,u.name customer_name FROM meter_ledger l JOIN users u ON u.id=l.user_id WHERE l.kind IN('adjustment','purchase') ORDER BY l.created_at DESC LIMIT 50`),pool.query(`SELECT id,external_id,name,last_seen_at FROM machines WHERE active AND (last_seen_at IS NULL OR last_seen_at<now()-interval '2 minutes') ORDER BY last_seen_at NULLS FIRST`)]);return {logins:auth.rows,credits:credits.rows,machineErrors:errors.rows};});
app.get('/api/admin/credit-settings',{preHandler:requireAdmin},async()=>{const {rows:[settings]}=await pool.query(`SELECT * FROM credit_settings WHERE id=true`);const {rows:promotions}=await pool.query(`SELECT * FROM promotions ORDER BY created_at DESC`);return {settings,promotions};});
app.patch('/api/admin/credit-settings',{preHandler:requireAdmin},async(req)=>{const b=parse(z.object({pricePerMeterCents:z.coerce.number().int().positive(),minPurchaseMeters:z.coerce.number().positive()}),req.body);const {rows:[settings]}=await pool.query(`UPDATE credit_settings SET price_per_meter_cents=$1,min_purchase_meters=$2,updated_at=now() WHERE id=true RETURNING *`,[b.pricePerMeterCents,b.minPurchaseMeters]);return {settings};});
app.post('/api/admin/promotions',{preHandler:requireAdmin},async(req)=>{const b=parse(z.object({name:z.string().min(2),discountPercent:z.coerce.number().min(0).max(100),startsAt:z.string().optional().nullable(),endsAt:z.string().optional().nullable()}),req.body);const {rows:[promotion]}=await pool.query(`INSERT INTO promotions(name,discount_percent,starts_at,ends_at) VALUES($1,$2,$3,$4) RETURNING *`,[b.name,b.discountPercent,b.startsAt||null,b.endsAt||null]);return {promotion};});
app.patch('/api/admin/machines/:id',{preHandler:requireAdmin},async(req,reply)=>{const b=parse(z.object({name:z.string().min(2),externalId:z.string().min(1),customerId:z.uuid().nullable(),active:z.boolean()}),req.body);const {rows:[machine]}=await pool.query(`UPDATE machines SET name=$1,external_id=$2,customer_id=$3,active=$4 WHERE id=$5 RETURNING id,name,external_id,customer_id,active`,[b.name,b.externalId,b.customerId,b.active,req.params.id]);if(!machine)return reply.code(404).send({error:'Máquina não encontrada.'});return {machine};});
app.delete('/api/admin/machines/:id',{preHandler:requireAdmin},async(req)=>{await pool.query(`UPDATE machines SET active=false WHERE id=$1`,[req.params.id]);return {ok:true};});
app.post('/api/admin/customers',{preHandler:requireAdmin},async(req)=>{const b=parse(z.object({name:z.string().min(2),email:z.email(),document:z.string().min(11),password:z.string().min(10)}),req.body);const {rows:[customer]}=await pool.query(`INSERT INTO users(name,email,document,password_hash,accepted_terms_at,accepted_privacy_at) VALUES($1,lower($2),$3,$4,now(),now()) RETURNING id,name,email,active`,[b.name,b.email,b.document,await argon2.hash(b.password)]);return {customer};});
app.patch('/api/admin/customers/:id',{preHandler:requireAdmin},async(req,reply)=>{const b=parse(z.object({name:z.string().min(2),email:z.email(),phone:z.string().optional().nullable(),active:z.boolean()}),req.body);const {rows:[customer]}=await pool.query(`UPDATE users SET name=$1,email=lower($2),phone=$3,active=$4,updated_at=now() WHERE id=$5 AND role='customer' RETURNING id,name,email,phone,active`,[b.name,b.email,b.phone||null,b.active,req.params.id]);if(!customer)return reply.code(404).send({error:'Cliente não encontrado.'});return {customer};});
app.delete('/api/admin/customers/:id',{preHandler:requireAdmin},async(req)=>{await pool.query(`UPDATE users SET active=false WHERE id=$1 AND role='customer'`,[req.params.id]);return {ok:true};});
app.get('/api/admin/backup',{preHandler:requireAdmin},async(_req,reply)=>{const tables={};for(const [name,query] of Object.entries({users:`SELECT id,role,name,email,document,phone,company_name,state_registration,postal_code,street,address_number,complement,neighborhood,city,state,active,created_at,updated_at FROM users`,purchases:`SELECT * FROM purchases`,machines:`SELECT id,customer_id,name,external_id,active,last_seen_at,created_at FROM machines`,ledger:`SELECT * FROM meter_ledger`,webhooks:`SELECT * FROM webhook_events`,audit:`SELECT * FROM audit_logs`}))tables[name]=(await pool.query(query)).rows;const date=new Date().toISOString().slice(0,10);reply.header('Content-Disposition',`attachment; filename="alma-backup-${date}.json"`).type('application/json');return {format:'alma-logical-backup-v1',createdAt:new Date().toISOString(),tables};});
app.get('/api/admin/customers',{preHandler:requireAdmin},async()=>{const {rows}=await pool.query(`SELECT u.id,u.name,u.email,u.document,u.active,u.created_at,b.balance_meters FROM users u JOIN customer_balances b ON b.user_id=u.id WHERE u.role='customer' ORDER BY u.created_at DESC`);return {customers:rows};});
app.post('/api/admin/customers/:id/credits',{preHandler:requireAdmin},async(req,reply)=>{const b=parse(z.object({meters:z.coerce.number().positive().max(1000000),reason:z.string().min(3).max(240)}),req.body);const result=await transaction(async c=>{const {rows:[customer]}=await c.query(`SELECT id,name FROM users WHERE id=$1 AND role='customer' AND active`,[req.params.id]);if(!customer)return null;const {rows:[entry]}=await c.query(`INSERT INTO meter_ledger(user_id,kind,meters,idempotency_key,description,metadata) VALUES($1,'adjustment',$2,$3,$4,$5) RETURNING id,meters,created_at`,[customer.id,b.meters,`admin-credit:${randomUUID()}`,`Crédito concedido pelo administrador: ${b.reason}`,{adminId:req.user.id,reason:b.reason}]);await c.query(`INSERT INTO audit_logs(actor_id,action,entity_type,entity_id,metadata) VALUES($1,'customer.credits.granted','user',$2,$3)`,[req.user.id,customer.id,{meters:b.meters,reason:b.reason,ledgerId:entry.id}]);return {customer,entry};});if(!result)return reply.code(404).send({error:'Cliente não encontrado ou inativo.'});return result;});
async function machine(req,reply){const id=String(req.headers['x-machine-id']??''),key=String(req.headers['x-machine-key']??'');const {rows:[m]}=await pool.query('SELECT * FROM machines WHERE id=$1 AND active',[id]);if(!m||!key||!timingSafeEqual(Buffer.from(m.api_key_hash),Buffer.from(hashKey(key))))return reply.code(401).send({error:'Credencial de máquina inválida.'});if(!m.customer_id)return reply.code(403).send({error:'Máquina ainda não atribuída a um cliente.'});req.machine=m;}
app.get('/api/machines/balance',{preHandler:machine},async(req)=>{await pool.query('UPDATE machines SET last_seen_at=now() WHERE id=$1',[req.machine.id]);const {rows:[b]}=await pool.query('SELECT balance_meters FROM customer_balances WHERE user_id=$1',[req.machine.customer_id]);return {balanceMeters:Number(b.balance_meters),allowed:Number(b.balance_meters)>0};});
app.post('/api/machines/consume',{preHandler:machine},async(req,reply)=>{const b=parse(z.object({eventId:z.string().min(1).max(200),meters:z.coerce.number().positive().max(100000),source:z.record(z.string(),z.unknown()).optional()}),req.body);try{return await transaction(async c=>{await c.query('SELECT pg_advisory_xact_lock(hashtext($1))',[req.machine.customer_id]);const existing=await c.query('SELECT id, user_id, meters, metadata FROM meter_ledger WHERE idempotency_key=$1',[`machine:${req.machine.id}:${b.eventId}`]);if(existing.rowCount){
      const previous=existing.rows[0];
      if (b.eventId.startsWith('fabrication:') && (previous.user_id !== req.machine.customer_id ||
          Number(previous.meters) !== -b.meters || previous.metadata?.sha256 !== b.source?.sha256)) {
        const error = new Error('A ordem já existe com dados diferentes.');
        error.statusCode=422;
        throw error;
      }
      if (['cancelled', 'settled-simulation'].includes(previous.metadata?.fabricationState)) return {accepted:false,code:'FABRICATION_CANCELLED'};
      return {accepted:true,duplicate:true};
    }const {rows:[bal]}=await c.query('SELECT balance_meters FROM customer_balances WHERE user_id=$1',[req.machine.customer_id]);if(Number(bal.balance_meters)<b.meters){const e=new Error('Saldo de metros insuficiente.');e.statusCode=409;throw e;}await c.query(`INSERT INTO meter_ledger(user_id,kind,meters,machine_id,idempotency_key,description,metadata) VALUES($1,'consumption',$2,$3,$4,'Consumo da perfiladeira',$5)`,[req.machine.customer_id,-b.meters,req.machine.id,`machine:${req.machine.id}:${b.eventId}`,b.source??{}]);await c.query('UPDATE machines SET last_seen_at=now() WHERE id=$1',[req.machine.id]);return {accepted:true,duplicate:false,balanceMeters:Math.round((Number(bal.balance_meters)-b.meters)*1000)/1000};});}catch(e){if(e.statusCode===409||e.statusCode===422)return reply.code(e.statusCode).send({error:e.message});throw e;}});
// The original debit row is the serialization point for acceptance and refund.
for (const action of ['accept', 'cancel', 'settle-simulation']) {
  app.post('/api/machines/fabrication-' + action, {preHandler: machine}, async (req, reply) => {
    const body = parse(z.object({
      orderId: z.uuid(), sha256: z.string().regex(/^[a-f0-9]{64}$/),
      ...(action !== 'cancel' ? { claimId: z.uuid() } : {}),
      ...(action === 'settle-simulation' ? { producedMm: z.number().int().min(0).max(100_000_000) } : {})
    }), req.body);
    if (action === 'settle-simulation' && process.env.IMA_ENABLE_SIMULATED_REFUNDS !== 'true')
      return reply.code(409).send({ code: 'FABRICATION_SIMULATION_DISABLED' });
    const { id: machineId, customer_id: customerId } = req.machine;
    const orderId = body.orderId.toLowerCase();
    const key = 'machine:' + machineId + ':fabrication:' + orderId;
    const result = await transaction(async db => {
      await db.query('SELECT pg_advisory_xact_lock(hashtext($1))', [customerId]);
      const { rows: [debit] } = await db.query(
        "SELECT id, meters, metadata FROM meter_ledger WHERE idempotency_key=$1 AND machine_id=$2 AND user_id=$3 AND kind='consumption' FOR UPDATE",
        [key, machineId, customerId]);
      if (!debit || debit.metadata?.system !== 'fabrication-release' ||
          debit.metadata.sha256 !== body.sha256 || Number(debit.meters) >= 0)
        return { code: 'FABRICATION_NOT_FOUND' };
      const state = debit.metadata.fabricationState;
      if (action === 'accept') {
        if (state === 'cancelled' || state === 'settled-simulation') return { code: 'FABRICATION_CANCELLED' };
        if (state === 'accepted' && debit.metadata.claimId !== body.claimId)
          return { code: 'FABRICATION_ALREADY_ACCEPTED' };
        if (state !== 'accepted') {
          await db.query('UPDATE meter_ledger SET metadata=metadata || $2::jsonb WHERE id=$1',
            [debit.id, JSON.stringify({ fabricationState: 'accepted', claimId: body.claimId })]);
        }
        return { accepted: true };
      }
      if (action === 'settle-simulation') {
        const plannedMm = Math.round(-Number(debit.meters) * 1000);
        if (!['accepted', 'settled-simulation'].includes(state) || debit.metadata.claimId !== body.claimId ||
            body.producedMm > plannedMm ||
            (state === 'settled-simulation' && body.producedMm !== debit.metadata.producedMm))
          return { code: 'FABRICATION_INVALID_SETTLEMENT' };
        const refundedMeters = (plannedMm - body.producedMm) / 1000;
        if (state === 'accepted') {
          if (refundedMeters > 0) {
            await db.query(`INSERT INTO meter_ledger(user_id,kind,meters,machine_id,idempotency_key,description,metadata)
              VALUES($1,'refund',$2,$3,$4,'Estorno de produção simulada',$5)`,
              [customerId, refundedMeters, machineId, key + ':refund',
               { orderId, originalDebitId: debit.id, sha256: body.sha256, producedMm: body.producedMm }]);
          }
          await db.query('UPDATE meter_ledger SET metadata=metadata || $2::jsonb WHERE id=$1',
            [debit.id, JSON.stringify({ fabricationState: 'settled-simulation', producedMm: body.producedMm })]);
        }
        const { rows: [balance] } = await db.query(
          'SELECT balance_meters FROM customer_balances WHERE user_id=$1', [customerId]);
        return { settled: true, refundedMeters, balanceMeters: Number(balance.balance_meters) };
      }
      if (state === 'settled-simulation') return { code: 'FABRICATION_ALREADY_ACCEPTED' };
      if (state === 'accepted') return { code: 'FABRICATION_ALREADY_ACCEPTED' };
      if (state !== 'approved' && state !== 'cancelled') return { code: 'FABRICATION_LEGACY_ORDER' };
      if (state === 'approved') {
        await db.query(`INSERT INTO meter_ledger(user_id,kind,meters,machine_id,idempotency_key,description,metadata)
          VALUES($1,'refund',$2,$3,$4,'Estorno de ordem de fabricação',$5)`,
          [customerId, -Number(debit.meters), machineId, key + ':refund',
           { orderId, originalDebitId: debit.id, sha256: body.sha256 }]);
        await db.query('UPDATE meter_ledger SET metadata=metadata || $2::jsonb WHERE id=$1',
          [debit.id, JSON.stringify({ fabricationState: 'cancelled' })]);
      }
      const { rows: [balance] } = await db.query(
        'SELECT balance_meters FROM customer_balances WHERE user_id=$1', [customerId]);
      return { cancelled: true, refundedMeters: -Number(debit.meters), balanceMeters: Number(balance.balance_meters) };
    });
    if (result.code) return reply.code(result.code === 'FABRICATION_NOT_FOUND' ? 404 : 409).send(result);
    return result;
  });
}

await app.listen({port:config.WEB_PORT,host:'0.0.0.0'});

