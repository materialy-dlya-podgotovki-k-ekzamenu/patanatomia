// Сетlify Function: автоматическая смена пароля студента.
// POST /.netlify/functions/change-password
//   { login, currentPassword, salt, iv, wrap }   (новые salt/iv/wrap — base64)
// Проверяет текущий пароль (PBKDF2 + AES-GCM unwrap), затем коммитит
// обновлённый users.json в GitHub-репозиторий. Переменные окружения:
//   GITHUB_TOKEN  — fine-grained token (Contents: Read and write)
//   GITHUB_REPO   — например "nickname/patanatomia"
//   GITHUB_BRANCH — необязательно, по умолчанию "main"

const crypto = require("crypto");
const https = require("https");

const ITER_DEFAULT = 200000;
const UA = "patanatomia-password-bot";

// --- простое ограничение частоты: не более 12 попыток в час с одного IP
const hits = new Map();
function limited(ip) {
  const now = Date.now();
  const arr = (hits.get(ip) || []).filter(t => now - t < 3600000);
  if (arr.length >= 12) return true;
  arr.push(now);
  hits.set(ip, arr);
  return false;
}

function resp(status, obj) {
  return {
    statusCode: status,
    headers: { "Content-Type": "application/json; charset=utf-8",
               "Cache-Control": "no-store" },
    body: JSON.stringify(obj),
  };
}

function request(url, options, body) {
  return new Promise((resolve, reject) => {
    const r = https.request(url, options, res => {
      const chunks = [];
      res.on("data", c => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode,
                                    buf: Buffer.concat(chunks) }));
    });
    r.on("error", reject);
    if (body) r.write(body);
    r.end();
  });
}

async function ghGet(repo, branch, token) {
  const url = `https://api.github.com/repos/${repo}/contents/users.json?ref=${branch}`;
  const r = await request(url, { method: "GET",
    headers: { "Authorization": `Bearer ${token}`, "User-Agent": UA,
               "Accept": "application/vnd.github+json" } }, null);
  let json = null;
  try { json = JSON.parse(r.buf.toString("utf8")); } catch (_) {}
  return { status: r.status, json };
}

async function ghPut(repo, branch, token, contentB64, sha, message) {
  const url = `https://api.github.com/repos/${repo}/contents/users.json`;
  const body = JSON.stringify({ message, content: contentB64, sha, branch });
  const r = await request(url, { method: "PUT",
    headers: { "Authorization": `Bearer ${token}`, "User-Agent": UA,
               "Accept": "application/vnd.github+json",
               "Content-Type": "application/json",
               "Content-Length": Buffer.byteLength(body) } }, body);
  let json = null;
  try { json = JSON.parse(r.buf.toString("utf8")); } catch (_) {}
  return { status: r.status, json };
}

function pbkdf2(password, salt, iterations) {
  return new Promise((resolve, reject) => {
    crypto.pbkdf2(password, salt, iterations, 32, "sha256",
      (err, key) => err ? reject(err) : resolve(key));
  });
}

function tryUnwrap(record, password, iter) {
  return new Promise(resolve => {
    (async () => {
      try {
        const dk = await pbkdf2(password, Buffer.from(record.salt, "base64"), iter);
        const w = Buffer.from(record.wrap, "base64");
        const tag = w.subarray(w.length - 16);       // тег GCM — последние 16 байт
        const data = w.subarray(0, w.length - 16);
        const d = crypto.createDecipheriv("aes-256-gcm", dk,
                                          Buffer.from(record.iv, "base64"));
        d.setAuthTag(tag);
        const key = Buffer.concat([d.update(data), d.final()]);
        resolve(key.length === 32 ? key : null);
      } catch (_) { resolve(null); }
    })();
  });
}

exports.handler = async (event) => {
  if (event.httpMethod !== "POST")
    return resp(405, { error: "Только POST" });

  const ip = (event.headers && (event.headers["x-nf-client-connection-ip"] ||
             event.headers["x-forwarded-for"] || "unknown")).split(",")[0].trim();
  if (limited(ip))
    return resp(429, { error: "Слишком много попыток, попробуйте позже" });

  let body;
  try { body = JSON.parse(event.body || "{}"); }
  catch (_) { return resp(400, { error: "Некорректный запрос" }); }

  const login = String(body.login || "").trim();
  const currentPassword = String(body.currentPassword || "");
  const newSalt = String(body.salt || "");
  const newIv = String(body.iv || "");
  const newWrap = String(body.wrap || "");
  if (!login || !currentPassword || !newSalt || !newIv || !newWrap)
    return resp(400, { error: "Не хватает полей" });

  const repo = process.env.GITHUB_REPO;
  const token = process.env.GITHUB_TOKEN;
  const branch = process.env.GITHUB_BRANCH || "main";
  if (!repo || !token)
    return resp(500, { error: "Функция не настроена (нет GITHUB_TOKEN/GITHUB_REPO)" });

  let conf;
  let sha;
  try {
    const g = await ghGet(repo, branch, token);
    if (g.status !== 200 || !g.json || !g.json.content)
      return resp(500, { error: "Не удалось прочитать users.json из репозитория" });
    sha = g.json.sha;
    conf = JSON.parse(Buffer.from(g.json.content, "base64").toString("utf8"));
  } catch (_) {
    return resp(500, { error: "Ошибка связи с GitHub" });
  }

  const u = (conf.users || []).find(x => x.login === login);
  if (!u) return resp(401, { error: "Неверный логин или пароль" });
  const iter = conf.iter || ITER_DEFAULT;

  const key = await tryUnwrap(u, currentPassword, iter);
  if (!key) return resp(401, { error: "Неверный логин или пароль" });

  const ns = Buffer.from(newSalt, "base64");
  const ni = Buffer.from(newIv, "base64");
  const nw = Buffer.from(newWrap, "base64");
  if (!(ns.length === 16 && ni.length === 12 && nw.length >= 40 && nw.length <= 80))
    return resp(400, { error: "Новые данные пароля некорректны" });

  // применяем изменение (при конфликте версий — перечитываем и повторяем)
  for (let attempt = 0; attempt < 3; attempt++) {
    u.salt = newSalt;
    u.iv = newIv;
    u.wrap = newWrap;
    const put = await ghPut(repo, branch, token,
      Buffer.from(JSON.stringify(conf, null, 1)).toString("base64"), sha,
      `Смена пароля: ${login} (автоматически)`);
    if (put.status >= 200 && put.status < 300)
      return resp(200, { ok: true,
        message: "Пароль изменён. Новый пароль начнёт действовать в течение 1–2 минут." });
    if (put.status === 409 && attempt < 2) {
      try {
        const g2 = await ghGet(repo, branch, token);
        if (g2.status !== 200) break;
        sha = g2.json.sha;
        conf = JSON.parse(Buffer.from(g2.json.content, "base64").toString("utf8"));
        const u2 = (conf.users || []).find(x => x.login === login);
        if (!u2) return resp(401, { error: "Неверный логин или пароль" });
        // заменяем u на свежую запись и повторяем
        Object.assign(u, {}); // держим ссылку в conf
        conf.users[conf.users.indexOf(u2)] = u;
        continue;
      } catch (_) { break; }
    }
    break;
  }
  return resp(502, { error: "GitHub не принял изменение, попробуйте позже" });
};
