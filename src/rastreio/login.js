// Login de um único usuário para o painel do santosfoundry.
//
// Configuração por segredos do Worker (nunca no código):
//   LOGIN_EMAIL           único email aceito
//   LOGIN_SENHA_HASH      pbkdf2-sha256$<iteracoes>$<salt b64url>$<hash b64url>
//   LOGIN_SESSAO_SEGREDO  segredo aleatório que assina o cookie de sessão
//   LOGIN_PERMITIR_TOKEN  opcional: "1" mantém o link antigo /painel/<token> como emergência
//
// Não há cadastro nem recuperação pública de senha. Sem os três segredos,
// o login fica desligado e o painel continua como antes (link com token).
import { aleatorio, selar, abrirSelo, lerCookie, origemOk, mesmo } from "./assinatura.js";
import { LOGO_IMG, NOME } from "./menu.js";

const COOKIE = "sf_sessao";
const SESSAO_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_TENTATIVAS = 5;
const TRAVA_MS = 15 * 60 * 1000;
const enc = new TextEncoder();

export const loginConfigurado = (env) => Boolean(
  String(env.LOGIN_EMAIL || "").trim()
  && String(env.LOGIN_SENHA_HASH || "").trim()
  && String(env.LOGIN_SESSAO_SEGREDO || "").length >= 32
);

const normalizarEmail = (email) => String(email || "").trim().toLowerCase();

function deB64url(texto) {
  const b64 = texto.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(texto.length / 4) * 4, "=");
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

const hex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");

async function sha256Hex(texto) {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(texto))));
}

// Confere a senha contra o hash PBKDF2 guardado. A senha em si nunca é guardada.
export async function senhaConfere(senha, guardado) {
  const [algoritmo, iteracoesTexto, saltTexto, hashTexto] = String(guardado || "").split("$");
  const iteracoes = Number(iteracoesTexto);
  if (algoritmo !== "pbkdf2-sha256" || !Number.isInteger(iteracoes) || iteracoes < 50000 || iteracoes > 100000) return false;
  let salt, esperado;
  try { salt = deB64url(saltTexto || ""); esperado = deB64url(hashTexto || ""); } catch { return false; }
  if (salt.length < 16 || esperado.length !== 32) return false;
  const chave = await crypto.subtle.importKey("raw", enc.encode(String(senha || "")), "PBKDF2", false, ["deriveBits"]);
  const derivado = new Uint8Array(await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: iteracoes }, chave, 256
  ));
  return mesmo(hex(derivado), hex(esperado));
}

export async function sessaoValida(req, env) {
  if (!loginConfigurado(env)) return false;
  const dados = await abrirSelo(env.LOGIN_SESSAO_SEGREDO, "login", lerCookie(req, COOKIE));
  return Boolean(dados && normalizarEmail(dados.email) === normalizarEmail(env.LOGIN_EMAIL));
}

const cookieSessao = (valor, segundos) =>
  `${COOKIE}=${valor}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${segundos}`;

function paginaLogin(erro = "", voltar = "/painel") {
  return `<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<link rel="icon" href="${LOGO_IMG}">
<title>Entrar · ${NOME}</title>
<style>
:root{--bg:#161d31;--s1:#283046;--s2:#343d55;--bd:#3b4253;--tx:#d0d2d6;--mut:#b4b7bd;--pri:#005ae3;--pri2:#0049b8;color-scheme:dark}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:76px 20px 20px;background:var(--bg);color:var(--tx);font:14px/1.45 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;-webkit-font-smoothing:antialiased}
.marca{position:fixed;top:18px;right:22px;display:flex;align-items:center;gap:12px;color:#fff;text-decoration:none}
.marca i{width:40px;height:40px;border-radius:12px;overflow:hidden;display:block;flex:none}.marca img{width:100%;height:100%;object-fit:cover;display:block}
.marca b{font-size:17px;font-weight:800;letter-spacing:-.03em;color:#fff}
main{width:min(420px,100%);background:var(--s1);border:1px solid var(--bd);border-radius:14px;padding:28px;box-shadow:0 1px 0 #ffffff05 inset}
h1{font-size:20px;font-weight:700;letter-spacing:-.01em;margin:0;color:#fff}p{color:var(--mut);line-height:1.5;margin:8px 0 0}
label{display:block;font-weight:600;margin:18px 0 7px;color:var(--tx)}
input{width:100%;padding:10px 12px;border-radius:10px;border:1px solid var(--bd);background:var(--bg);color:var(--tx);font:inherit;min-height:42px}
input:focus{border-color:var(--pri);outline:none;box-shadow:0 0 0 3px #3b82f633}
button{width:100%;margin-top:22px;padding:12px;border:1px solid var(--pri);border-radius:10px;background:var(--pri);color:#fff;font:inherit;font-weight:600;cursor:pointer}
button:hover{background:var(--pri2)}
.erro{background:#2a1117;border:1px solid #5b2430;color:#ffd2d4;border-radius:10px;padding:12px;margin-top:18px}
@media(max-width:700px){.marca{top:14px;right:16px}.marca i{width:34px;height:34px;border-radius:10px}.marca b{font-size:16px}main{padding:24px}}
</style>
</head>
<body>
<header class="marca" aria-label="${NOME}"><i><img src="${LOGO_IMG}" alt="" width="40" height="40"></i><b>${NOME}</b></header>
<main>
  <h1>Entrar</h1>
  <p>Acesso privado. Entre com seu email e sua senha.</p>
  ${erro ? `<div class="erro" role="alert">${erro}</div>` : ""}
  <form method="post" action="/login">
    <input type="hidden" name="voltar" value="${voltar.replace(/"/g, "&quot;")}">
    <label for="email">Email</label>
    <input id="email" name="email" type="email" autocomplete="username" required autofocus>
    <label for="senha">Senha</label>
    <input id="senha" name="senha" type="password" autocomplete="current-password" required>
    <button type="submit">Entrar</button>
  </form>
</main>
</body>
</html>`;
}

const html = (corpo, status = 200) => new Response(corpo, {
  status,
  headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
});

function voltarSeguro(valor) {
  const caminho = String(valor || "/painel");
  return caminho === "/painel" || caminho.startsWith("/painel/") ? caminho : "/painel";
}

async function chaveTentativas(req, email) {
  const ip = req.headers.get("cf-connecting-ip") || req.headers.get("x-forwarded-for") || "sem-ip";
  return `login:tentativas:${await sha256Hex(`${ip}|${email}`)}`;
}

export async function rotaLogin(req, env, url) {
  if (!loginConfigurado(env)) return new Response("Não encontrado", { status: 404 });
  if (await sessaoValida(req, env)) {
    return new Response(null, { status: 303, headers: { location: "/painel", "cache-control": "no-store" } });
  }
  if (req.method === "GET") return html(paginaLogin("", voltarSeguro(url.searchParams.get("voltar"))));
  if (req.method !== "POST") return new Response("Método não permitido", { status: 405 });
  if (!origemOk(req, url)) return html(paginaLogin("Não foi possível entrar. Tente de novo."), 403);

  const form = await req.formData().catch(() => null);
  const email = normalizarEmail(form?.get("email"));
  const senha = String(form?.get("senha") || "");
  const voltar = voltarSeguro(form?.get("voltar"));
  const chave = await chaveTentativas(req, email);
  const agora = Date.now();
  const tentativas = env.VISITAS ? await env.VISITAS.get(chave, "json").catch(() => null) : null;

  if (tentativas?.travadoAte > agora) {
    return html(paginaLogin("Muitas tentativas. Aguarde alguns minutos e tente de novo.", voltar), 429);
  }

  const emailOk = mesmo(email, normalizarEmail(env.LOGIN_EMAIL));
  const senhaOk = await senhaConfere(senha, env.LOGIN_SENHA_HASH);
  if (!emailOk || !senhaOk) {
    if (env.VISITAS) {
      const total = (Number(tentativas?.total) || 0) + 1;
      const registro = total >= MAX_TENTATIVAS
        ? { total: 0, travadoAte: agora + TRAVA_MS }
        : { total, travadoAte: 0 };
      await env.VISITAS.put(chave, JSON.stringify(registro), { expirationTtl: 3600 }).catch(() => {});
    }
    return html(paginaLogin("Email ou senha incorretos.", voltar), 401);
  }

  if (env.VISITAS) await env.VISITAS.delete(chave).catch(() => {});
  const sessao = await selar(env.LOGIN_SESSAO_SEGREDO, "login", { email, jti: aleatorio() }, SESSAO_MS);
  return new Response(null, {
    status: 303,
    headers: {
      location: voltar,
      "cache-control": "no-store",
      "set-cookie": cookieSessao(sessao, Math.floor(SESSAO_MS / 1000)),
    },
  });
}

export function rotaLogout() {
  return new Response(null, {
    status: 303,
    headers: { location: "/login", "cache-control": "no-store", "set-cookie": cookieSessao("", 0) },
  });
}

export function irParaLogin(url) {
  const voltar = encodeURIComponent(`${url.pathname}${url.search}`);
  return new Response(null, {
    status: 303,
    headers: { location: `/login?voltar=${voltar}`, "cache-control": "no-store" },
  });
}
