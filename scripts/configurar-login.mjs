#!/usr/bin/env node
// Configura o login de um único usuário do painel.
//
// Rode no seu terminal (Codespaces ou computador), na pasta do projeto:
//   npm run configurar-login
//
// O script pede email e senha sem mostrar a senha, gera o hash PBKDF2 e o
// segredo de sessão, e grava os três segredos no Worker via wrangler.
// Nada é impresso na tela além das confirmações do wrangler.
import { spawn } from "node:child_process";
import { pbkdf2Sync, randomBytes } from "node:crypto";
import { createInterface } from "node:readline";

const ITERACOES = 100000; // máximo aceito pelo WebCrypto do Cloudflare Workers
const b64url = (bytes) => Buffer.from(bytes).toString("base64url");

function perguntar(texto, { oculto = false } = {}) {
  return new Promise((resolve) => {
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    if (oculto) {
      const escrever = rl._writeToOutput.bind(rl);
      let primeira = true;
      rl._writeToOutput = (trecho) => {
        if (primeira) { escrever(trecho); primeira = false; }
      };
    }
    rl.question(texto, (resposta) => {
      rl.close();
      if (oculto) process.stdout.write("\n");
      resolve(resposta);
    });
  });
}

function gravarSegredo(nome, valor) {
  return new Promise((resolve, reject) => {
    const filho = spawn("npx", ["wrangler", "secret", "put", nome], { stdio: ["pipe", "inherit", "inherit"] });
    filho.on("error", reject);
    filho.on("close", (codigo) => codigo === 0 ? resolve() : reject(new Error(`wrangler falhou ao gravar ${nome} (código ${codigo})`)));
    filho.stdin.end(valor);
  });
}

const email = (await perguntar("Email que vai entrar no painel: ")).trim().toLowerCase();
if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
  console.error("Email inválido. Nada foi gravado.");
  process.exit(1);
}

const senha = await perguntar("Senha do painel (não aparece na tela): ", { oculto: true });
if (senha.length < 12) {
  console.error("Use uma senha com pelo menos 12 caracteres. Nada foi gravado.");
  process.exit(1);
}
const confirmacao = await perguntar("Repita a senha: ", { oculto: true });
if (senha !== confirmacao) {
  console.error("As senhas não conferem. Nada foi gravado.");
  process.exit(1);
}

const salt = randomBytes(24);
const hash = pbkdf2Sync(senha, salt, ITERACOES, 32, "sha256");
const guardado = `pbkdf2-sha256$${ITERACOES}$${b64url(salt)}$${b64url(hash)}`;
const segredoSessao = randomBytes(48).toString("hex");

await gravarSegredo("LOGIN_EMAIL", email);
await gravarSegredo("LOGIN_SENHA_HASH", guardado);
await gravarSegredo("LOGIN_SESSAO_SEGREDO", segredoSessao);

console.log("\nLogin configurado. Publique com: npm run publicar");
console.log("Depois abra /login no endereço do Worker e entre com seu email e senha.");
console.log("O link antigo /painel/<senha> para de funcionar quando o login está configurado.");
