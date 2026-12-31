// Batfy: rastreio de vendas e atribuição de anúncios (alternativa à UTMify), num Cloudflare Worker.
// Rotas:
//   POST /api-credentials/orders   vendas no formato da UTMify (cabeçalho x-api-token, criado em Integrações)
//   POST /wh/<id>                  webhook de Cakto, Kiwify, Hotmart, PerfectPay ou TMB (Integrações > Webhooks)
//   GET  /r/v1.js                  script de rastreio para as páginas do cliente
//   POST /r/e                      eventos do script (visita, checkout)
//   /login, /logout, /painel/...   painel com login de um único usuário (login.js), quando configurado
//   /painel/<PAINEL_TOKEN>/...     painel pelo link com token (sem login configurado, ou emergência)
//   /conector/meta/*, /meta/volta  "Entrar com Facebook" (conector-meta.js)
//   /conector/zernio/*, /whatsapp/volta/<estado>, /whatsapp/evento  WhatsApp em um clique (whatsapp-zernio.js)
//   cron                           gasto da Meta (leitor-meta.js), de hora em hora
import { apiUtmify } from "./rastreio/rotas.js";
import { rotaPainelRastreio } from "./rastreio/painel.js";
import { receberWebhook } from "./rastreio/webhooks.js";
import { servirScript, receberEventoDaPagina } from "./rastreio/script.js";
import { atualizarGasto } from "./rastreio/leitor-meta.js";
import { comMeta } from "./rastreio/conexao-meta.js";
import { rotaConector, voltaDoFacebook } from "./rastreio/conector-meta.js";
import { rotaConectorZernio, voltaDoWhatsapp, receberEventoWhatsapp } from "./rastreio/whatsapp-zernio.js";
import { loginConfigurado, rotaLogin, rotaLogout, sessaoValida, irParaLogin } from "./rastreio/login.js";
import { rotaPagamentos } from "./pagamentos/rotas.js";
import { CSS_PAINEL } from "./funil.js";
import { identidade, lerVisita, guardarVisita, capi, eventoWeb, sha256, aleatorio, ipDe, UTMS, cookies, iguais } from "./util.js";
export { RastreioDB } from "./rastreio/objeto.js"; // Durable Object (SQLite) com pedidos, eventos, webhooks e credenciais

const UTIL = { identidade, lerVisita, guardarVisita, capi, eventoWeb, sha256, aleatorio, ipDe, UTMS, cookies };

export function esc(s) {
  return String(s || "—").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

const naoAchei = () => new Response("Não encontrado", { status: 404 });

async function painel(req, env, url) {
  const [, , token = "", sub = ""] = url.pathname.split("/");
  if (!env.PAINEL_TOKEN || !iguais(token, env.PAINEL_TOKEN)) return naoAchei();
  return (await rotaPainelRastreio(req, env, url, token, sub, esc, CSS_PAINEL)) || naoAchei();
}

// Com login configurado, o painel mora em /painel/... e o token interno nunca
// aparece na URL, nos links da página nem nos redirecionamentos.
async function painelComLogin(req, env, url) {
  if (!env.PAINEL_TOKEN) return naoAchei();
  if (!await sessaoValida(req, env)) return irParaLogin(url);
  const resto = url.pathname === "/painel" ? "" : url.pathname.slice("/painel".length);
  const interna = new URL(url);
  interna.pathname = `/painel/${env.PAINEL_TOKEN}${resto}`;
  const resposta = await painel(new Request(interna, req), env, interna);
  return semTokenNaResposta(resposta, env);
}

async function semTokenNaResposta(resposta, env) {
  const cabecalhos = new Headers(resposta.headers);
  const location = cabecalhos.get("location");
  if (location) cabecalhos.set("location", location.split(`/painel/${env.PAINEL_TOKEN}`).join("/painel"));
  const tipo = cabecalhos.get("content-type") || "";
  if (!/(text\/html|text\/plain|application\/json)/.test(tipo)) {
    return new Response(resposta.body, { status: resposta.status, headers: cabecalhos });
  }
  let corpo = (await resposta.text()).split(`/painel/${env.PAINEL_TOKEN}`).join("/painel");
  if (tipo.includes("text/html") && corpo.includes("</body>")) {
    const sair = `<a href="/logout" style="position:fixed;right:14px;bottom:14px;z-index:9999;background:#10182b;color:#fff;border:1px solid #33456e;border-radius:999px;padding:9px 14px;font:700 13px system-ui,sans-serif;text-decoration:none">Sair</a>`;
    corpo = corpo.replace("</body>", `${sair}</body>`);
  }
  cabecalhos.delete("content-length");
  return new Response(corpo, { status: resposta.status, headers: cabecalhos });
}

export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    const p = url.pathname;
    try {
      if (p === "/login") return await rotaLogin(req, env, url);
      if (p === "/logout") return rotaLogout();
      if (p.startsWith("/painel-estatico/") && env.ASSETS) {
        if (loginConfigurado(env) && !await sessaoValida(req, env)) return irParaLogin(url);
        return env.ASSETS.fetch(req);
      }
      env = await comMeta(env); // perfis da Meta e pixel cadastrados na tela (Integrações) por cima dos segredos
      if (p === "/api-credentials/orders") return await apiUtmify(req, env, ctx, UTIL);
      if (p.startsWith("/wh/")) return await receberWebhook(req, env, url, UTIL);
      if (p === "/r/v1.js") return await servirScript(env);
      if (p === "/r/e") return await receberEventoDaPagina(req, env, ctx);
      if (p.startsWith("/conector/meta/")) return await rotaConector(req, env, url); // central do "Entrar com Facebook"
      if (p === "/meta/volta") {
        const resposta = await voltaDoFacebook(req, env, url);
        return loginConfigurado(env) ? semTokenNaResposta(resposta, env) : resposta;
      }
      if (p.startsWith("/conector/zernio/")) return await rotaConectorZernio(req, env, url); // central do WhatsApp
      if (p.startsWith("/whatsapp/volta/")) {
        const resposta = await voltaDoWhatsapp(req, env, url);
        return loginConfigurado(env) ? semTokenNaResposta(resposta, env) : resposta;
      }
      if (p === "/whatsapp/evento" && req.method === "POST") return await receberEventoWhatsapp(req, env);
      if (p.startsWith("/api/pagamentos/")) return await rotaPagamentos(req, env, url);
      if (p === "/painel" || p.startsWith("/painel/")) {
        if (!loginConfigurado(env)) return await painel(req, env, url);
        const [, , primeiro = ""] = p.split("/");
        const peloToken = env.PAINEL_TOKEN && iguais(primeiro, env.PAINEL_TOKEN);
        if (peloToken) return env.LOGIN_PERMITIR_TOKEN === "1" ? await painel(req, env, url) : naoAchei();
        return await painelComLogin(req, env, url);
      }
      return naoAchei();
    } catch (err) {
      console.error("erro", p, err && err.message);
      return new Response("Erro interno", { status: 500 });
    }
  },
  // Cron (wrangler: triggers.crons): lê o gasto da Meta dos últimos 3 dias com o token do dono.
  async scheduled(_evento, env, ctx) {
    ctx.waitUntil(comMeta(env).then((e) => atualizarGasto(e)).then((r) => console.log("gasto da Meta", r.ok ? `ok ${r.contas} conta(s) R$ ${r.total}` : r.erro)));
  },
};
