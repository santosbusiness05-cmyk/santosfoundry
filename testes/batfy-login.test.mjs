import test from "node:test";
import assert from "node:assert/strict";
import { pbkdf2Sync } from "node:crypto";
import { loginConfigurado, rotaLogin, rotaLogout, sessaoValida, senhaConfere } from "../src/rastreio/login.js";

const salt = Buffer.from("salt-de-teste-com-24-bytes!");
const hash = pbkdf2Sync("senha-correta-de-teste", salt, 100000, 32, "sha256");
const envBase = {
  LOGIN_EMAIL: "santos@exemplo.com",
  LOGIN_SENHA_HASH: `pbkdf2-sha256$100000$${salt.toString("base64url")}$${hash.toString("base64url")}`,
  LOGIN_SESSAO_SEGREDO: "segredo-de-sessao-de-teste-com-mais-de-32-caracteres",
};

function kv() {
  const dados = new Map();
  return {
    async get(chave, tipo) {
      const valor = dados.get(chave);
      return valor && tipo === "json" ? JSON.parse(valor) : valor || null;
    },
    async put(chave, valor) { dados.set(chave, valor); },
    async delete(chave) { dados.delete(chave); },
  };
}

const postLogin = (email, senha) => new Request("https://santosfoundry.test/login", {
  method: "POST",
  headers: { "content-type": "application/x-www-form-urlencoded", origin: "https://santosfoundry.test" },
  body: new URLSearchParams({ email, senha, voltar: "/painel/pedidos" }),
});

test("login só liga com email, hash e segredo de sessão", () => {
  assert.equal(loginConfigurado(envBase), true);
  assert.equal(loginConfigurado({ ...envBase, LOGIN_EMAIL: "" }), false);
  assert.equal(loginConfigurado({ ...envBase, LOGIN_SESSAO_SEGREDO: "curto" }), false);
});

test("senha confere somente contra o hash PBKDF2", async () => {
  assert.equal(await senhaConfere("senha-correta-de-teste", envBase.LOGIN_SENHA_HASH), true);
  assert.equal(await senhaConfere("senha-errada", envBase.LOGIN_SENHA_HASH), false);
  assert.equal(await senhaConfere("senha-correta-de-teste", "texto-puro"), false);
});

test("só o email configurado entra e recebe cookie de sessão seguro", async () => {
  const env = { ...envBase, VISITAS: kv() };
  const url = new URL("https://santosfoundry.test/login");

  const outroEmail = await rotaLogin(postLogin("outro@exemplo.com", "senha-correta-de-teste"), env, url);
  assert.equal(outroEmail.status, 401);
  assert.match(await outroEmail.text(), /Email ou senha incorretos/);

  const ok = await rotaLogin(postLogin("SANTOS@exemplo.com", "senha-correta-de-teste"), env, url);
  assert.equal(ok.status, 303);
  assert.equal(ok.headers.get("location"), "/painel/pedidos");
  const cookie = ok.headers.get("set-cookie");
  assert.match(cookie, /^sf_sessao=/);
  assert.match(cookie, /HttpOnly; Secure; SameSite=Lax/);

  const comSessao = new Request("https://santosfoundry.test/painel", { headers: { cookie: cookie.split(";")[0] } });
  assert.equal(await sessaoValida(comSessao, env), true);
  assert.equal(await sessaoValida(new Request("https://santosfoundry.test/painel"), env), false);
});

test("cinco senhas erradas travam novas tentativas", async () => {
  const env = { ...envBase, VISITAS: kv() };
  const url = new URL("https://santosfoundry.test/login");
  for (let i = 0; i < 5; i++) {
    assert.equal((await rotaLogin(postLogin("santos@exemplo.com", "errada"), env, url)).status, 401);
  }
  const travado = await rotaLogin(postLogin("santos@exemplo.com", "senha-correta-de-teste"), env, url);
  assert.equal(travado.status, 429);
});

test("logout limpa o cookie e volta para o login", async () => {
  const resposta = rotaLogout();
  assert.equal(resposta.status, 303);
  assert.equal(resposta.headers.get("location"), "/login");
  assert.match(resposta.headers.get("set-cookie"), /Max-Age=0/);
});
