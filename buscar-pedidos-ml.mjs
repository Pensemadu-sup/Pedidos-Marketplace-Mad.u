// Busca pedidos do Mercado Livre, renova o token e grava data/ml-pedidos.enc.json criptografado.
// Exige Node 18 ou mais novo.
import { webcrypto as crypto } from "node:crypto";
import { mkdirSync, writeFileSync, readFileSync, existsSync } from "node:fs";

const env = n => (process.env[n] || "").trim();
const APP_ID = env("ML_APP_ID"), SECRET = env("ML_CLIENT_SECRET"), REDIRECT = env("ML_REDIRECT_URI");
const SENHA = env("SITE_PASSWORD").normalize("NFC");
const DIAS = Number(env("DIAS")) > 0 ? Number(env("DIAS")) : 60;
// Fica FORA de data/, então não é publicado no site. O workflow guarda este arquivo no repositório.
const ARQ_TOKEN = "segredos/ml-token.enc.json";
const API = "https://api.mercadolibre.com";

if (!APP_ID || !SECRET || !SENHA) {
  console.error("Faltam segredos: ML_APP_ID, ML_CLIENT_SECRET, SITE_PASSWORD");
  process.exit(1);
}

const espera = ms => new Promise(s => setTimeout(s, ms));
const b64 = b => Buffer.from(b).toString("base64");
const unb64 = s => new Uint8Array(Buffer.from(s, "base64"));
const TZ = "America/Sao_Paulo";
const ymd = iso => (iso ? new Date(iso).toLocaleDateString("sv-SE", { timeZone: TZ }) : "");

async function chave(salt, uso) {
  const m = await crypto.subtle.importKey("raw", new TextEncoder().encode(SENHA), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: 250000, hash: "SHA-256" }, m, { name: "AES-GCM", length: 256 }, false, [uso]);
}
async function cifrar(obj) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const c = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await chave(salt, "encrypt"), new TextEncoder().encode(JSON.stringify(obj)));
  return JSON.stringify({ salt: b64(salt), iv: b64(iv), dados: b64(new Uint8Array(c)) });
}
async function decifrar(j) {
  const t = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(j.iv) }, await chave(unb64(j.salt), "decrypt"), unb64(j.dados));
  return JSON.parse(new TextDecoder().decode(t));
}

// O refresh_token do ML vale uma vez só: o novo é gravado ANTES de qualquer outra coisa.
async function obterToken() {
  let corpo;
  if (env("ML_CODE")) {
    if (!REDIRECT) throw new Error("Para usar o código de autorização, informe ML_REDIRECT_URI.");
    corpo = { grant_type: "authorization_code", code: env("ML_CODE"), redirect_uri: REDIRECT };
    console.log("Trocando o código de autorização por tokens.");
  } else if (existsSync(ARQ_TOKEN)) {
    const t = await decifrar(JSON.parse(readFileSync(ARQ_TOKEN, "utf8")));
    corpo = { grant_type: "refresh_token", refresh_token: t.refresh_token };
  } else {
    throw new Error("Sem token guardado. Rode o workflow uma vez informando o código de autorização.");
  }
  const r = await fetch(`${API}/oauth/token`, {
    method: "POST",
    headers: { accept: "application/json", "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: APP_ID, client_secret: SECRET, ...corpo }),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.access_token) throw new Error(`ML recusou o token (${r.status}): ${j.error || ""} ${j.message || ""}`.trim());
  mkdirSync("segredos", { recursive: true });
  writeFileSync(ARQ_TOKEN, await cifrar({ refresh_token: j.refresh_token, user_id: j.user_id, em: new Date().toISOString() }));
  console.log("Token renovado e guardado.");
  return j;
}

async function get(url, token, extra = {}, tentativas = 5) {
  let ultimo = "";
  for (let i = 0; i < tentativas; i++) {
    let r;
    try { r = await fetch(API + url, { headers: { Authorization: `Bearer ${token}`, Accept: "application/json", ...extra } }); }
    catch (e) { ultimo = e.message; await espera(1500 * (i + 1)); continue; }
    if (r.ok) return r.json();
    if (r.status === 404) return null;
    if (r.status === 429 || r.status >= 500) { ultimo = String(r.status); await espera(1500 * (i + 1)); continue; }
    throw new Error(`ML respondeu ${r.status} em ${url.split("?")[0]}`);
  }
  throw new Error(`Muitas tentativas (${ultimo}) em ${url.split("?")[0]}`);
}

const LOGISTICA = { fulfillment: "FULL", self_service: "FLEX" };

async function main() {
  const tk = await obterToken();
  const token = tk.access_token, seller = tk.user_id;

  // 1) pedidos dos últimos DIAS dias
  const desde = new Date(Date.now() - DIAS * 864e5).toISOString();
  const ordens = [];
  for (let off = 0; ; off += 50) {
    const q = `/orders/search?seller=${seller}&order.date_created.from=${encodeURIComponent(desde)}&sort=date_desc&limit=50&offset=${off}`;
    const d = await get(q, token);
    const lote = d?.results || [];
    ordens.push(...lote);
    if (lote.length < 50 || off >= 9950) break;
  }
  console.log(`${ordens.length} pedidos no ML`);

  // 2) envio de cada pedido (status, tipo de logística, endereço, prazo de despacho)
  const idsEnvio = [...new Set(ordens.map(o => o.shipping?.id).filter(Boolean))];
  const envios = {};
  for (let i = 0; i < idsEnvio.length; i += 5) {
    await Promise.all(idsEnvio.slice(i, i + 5).map(async id => {
      const s = await get(`/shipments/${id}`, token, { "x-format-new": "true" });
      const sla = await get(`/shipments/${id}/sla`, token).catch(() => null);
      envios[id] = { s, sla };
    }));
  }

  // 3) normaliza (mesmo formato do painel VTEX, com canal e dados de envio)
  const pedidos = ordens.map(o => {
    const e = envios[o.shipping?.id] || {}, s = e.s || {}, end = s.receiver_address || {};
    const limite = e.sla?.expected_date || s.shipping_option?.estimated_handling_limit?.date || "";
    const un = (end.state?.id || "").replace(/^BR-/, "");
    return {
      id: String(o.id),
      canal: "ML",
      packId: o.pack_id ? String(o.pack_id) : "",
      data: o.date_created,
      status: o.status,
      valor: o.total_amount || 0,
      frete: 0,
      desconto: 0,
      estado: un,
      cidade: end.city?.name || "",
      cep: end.zip_code || "",
      rua: end.street_name || "",
      numero: end.street_number || "",
      complemento: end.comment || "",
      bairro: end.neighborhood?.name || "",
      cliente: end.receiver_name || [o.buyer?.first_name, o.buyer?.last_name].filter(Boolean).join(" ") || o.buyer?.nickname || "",
      telefone: end.receiver_phone || "",
      apelido: o.buyer?.nickname || "",
      logistica: LOGISTICA[s.logistic_type] || (s.logistic_type ? "Envio" : ""),
      envioId: o.shipping?.id ? String(o.shipping.id) : "",
      statusEnvio: s.status || "",
      subStatusEnvio: s.substatus || "",
      despacharAte: ymd(limite),
      pagamento: o.payments?.[0]?.payment_type || "",
      parcelas: o.payments?.[0]?.installments || 1,
      cupom: "",
      itens: (o.order_items || []).map(x => ({
        ref: x.item?.seller_sku || x.item?.seller_custom_field || x.item?.id || "",
        nome: x.item?.title || "",
        qtd: x.quantity || 0,
        preco: x.unit_price || 0,
        imagem: "",
      })),
    };
  });
  console.log(`${pedidos.filter(p => p.despacharAte).length} de ${pedidos.length} com prazo de despacho`);
  if (pedidos[0]) console.log("Exemplo (sem dados pessoais):", JSON.stringify({ logistica: pedidos[0].logistica, statusEnvio: pedidos[0].statusEnvio, despacharAte: pedidos[0].despacharAte }));

  // 4) criptografa para o navegador
  mkdirSync("data", { recursive: true });
  writeFileSync("data/ml-pedidos.enc.json", await cifrar({ atualizado: new Date().toISOString(), inicio: desde, pedidos }));
  console.log(`Gravado: ${pedidos.length} pedidos`);
}

main().catch(e => { console.error("Erro:", e.message); process.exit(1); });
